package ftth

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"path"
	"sort"
	"strings"
	"unicode"

	tci "github.com/atomicdeploy/tci-captcha"
	"golang.org/x/net/html"
)

type loginContract struct {
	action       *url.URL
	hidden       url.Values
	usernameName string
	passwordName string
	captchaName  string
	csrfName     string
	captchaURL   *url.URL
}

func parseDocument(payload []byte) (*html.Node, error) {
	document, err := html.Parse(bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("%w: malformed HTML", tci.ErrProtocolChanged)
	}
	return document, nil
}

func walk(node *html.Node, visit func(*html.Node) bool) {
	if node == nil {
		return
	}
	stack := []*html.Node{node}
	for len(stack) > 0 {
		current := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if !visit(current) {
			continue
		}
		// Push in reverse sibling order so the leftmost child is visited
		// first, matching recursive preorder traversal without consuming the
		// goroutine stack on deeply nested, untrusted portal HTML.
		for child := current.LastChild; child != nil; child = child.PrevSibling {
			stack = append(stack, child)
		}
	}
}

func elements(node *html.Node, tag string) []*html.Node {
	var found []*html.Node
	walk(node, func(current *html.Node) bool {
		if current.Type == html.ElementNode && strings.EqualFold(current.Data, tag) {
			found = append(found, current)
		}
		return true
	})
	return found
}

func attribute(node *html.Node, name string) (string, bool) {
	for _, attr := range node.Attr {
		if strings.EqualFold(attr.Key, name) {
			return attr.Val, true
		}
	}
	return "", false
}

func hasAttribute(node *html.Node, name string) bool {
	_, ok := attribute(node, name)
	return ok
}

func nodeText(node *html.Node) string {
	if effectivelyHidden(node) {
		return ""
	}
	var builder strings.Builder
	walk(node, func(current *html.Node) bool {
		if hidesRenderedContent(current) {
			return false
		}
		if current.Type == html.TextNode {
			builder.WriteByte(' ')
			builder.WriteString(current.Data)
		}
		return true
	})
	return collapseSpace(builder.String())
}

// hidesRenderedContent identifies native HTML subtrees that cannot provide
// visible authentication, offer, usage, or purchase-result evidence. CSS is
// outside this deliberately small HTML client, but these mechanisms are
// unambiguous and must never count as portal evidence.
func hidesRenderedContent(node *html.Node) bool {
	if node == nil || node.Type != html.ElementNode {
		return false
	}
	switch strings.ToLower(node.Data) {
	case "script", "style", "template", "noscript":
		return true
	}
	if hasAttribute(node, "hidden") {
		return true
	}
	if value, ok := attribute(node, "aria-hidden"); ok && strings.EqualFold(strings.TrimSpace(value), "true") {
		return true
	}
	if value, ok := attribute(node, "class"); ok && hiddenUtilityClass(value) {
		return true
	}
	if value, ok := attribute(node, "style"); ok && inlineStyleHides(value) {
		return true
	}
	return false
}

// hiddenUtilityClass recognizes common static CSS utility classes whose
// rendered content is unavailable to a user. The client cannot evaluate an
// arbitrary stylesheet, so receipt and authentication evidence using any of
// these classes is conservatively ignored.
func hiddenUtilityClass(value string) bool {
	for _, className := range strings.Fields(strings.ToLower(value)) {
		switch className {
		case "hidden", "d-none", "d-sm-none", "d-md-none", "d-lg-none", "d-xl-none", "d-xxl-none",
			"collapse", "invisible", "visually-hidden", "sr-only", "hide", "is-hidden":
			return true
		}
	}
	return false
}

func inlineStyleHides(value string) bool {
	for _, declaration := range strings.Split(value, ";") {
		parts := strings.SplitN(declaration, ":", 2)
		if len(parts) != 2 {
			continue
		}
		property := strings.ToLower(strings.TrimSpace(parts[0]))
		setting := strings.ToLower(strings.TrimSpace(parts[1]))
		setting = strings.TrimSpace(strings.TrimSuffix(setting, "!important"))
		if property == "display" && setting == "none" {
			return true
		}
		if property == "visibility" && (setting == "hidden" || setting == "collapse") {
			return true
		}
	}
	return false
}

func isHiddenInput(node *html.Node) bool {
	if node == nil || node.Type != html.ElementNode || !strings.EqualFold(node.Data, "input") {
		return false
	}
	typeValue, _ := attribute(node, "type")
	return strings.EqualFold(strings.TrimSpace(typeValue), "hidden")
}

func effectivelyHidden(node *html.Node) bool {
	for current := node; current != nil; current = current.Parent {
		if hidesRenderedContent(current) {
			return true
		}
	}
	return false
}

func collapseSpace(value string) string {
	return strings.Join(strings.FieldsFunc(value, unicode.IsSpace), " ")
}

func normalizedIdentifier(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	var builder strings.Builder
	for _, character := range value {
		if unicode.IsLetter(character) || unicode.IsDigit(character) {
			builder.WriteRune(character)
		}
	}
	return builder.String()
}

func fieldIdentifier(node *html.Node) string {
	name, _ := attribute(node, "name")
	id, _ := attribute(node, "id")
	return normalizedIdentifier(name + " " + id)
}

func parseLoginContract(client *Client, document *html.Node, documentURL *url.URL) (loginContract, error) {
	forms := elements(document, "form")
	var best *html.Node
	bestScore := -1
	for _, form := range forms {
		if effectivelyHidden(form) {
			continue
		}
		score := loginFormScore(form)
		if score > bestScore {
			best = form
			bestScore = score
		}
	}
	if best == nil || bestScore < 4 {
		return loginContract{}, fmt.Errorf("%w: login form was not found", tci.ErrProtocolChanged)
	}

	method, _ := attribute(best, "method")
	if !strings.EqualFold(strings.TrimSpace(method), "post") {
		return loginContract{}, fmt.Errorf("%w: login form is not an explicit POST contract", tci.ErrProtocolChanged)
	}
	actionReference, actionPresent := attribute(best, "action")
	if !actionPresent || strings.TrimSpace(actionReference) == "" {
		return loginContract{}, fmt.Errorf("%w: login form action is missing", tci.ErrProtocolChanged)
	}
	action, err := client.resolve(documentURL, actionReference)
	if err != nil {
		return loginContract{}, err
	}
	if !pathWithinSubtree(client.baseURL.Path, action.Path) {
		return loginContract{}, fmt.Errorf("%w: login form action left the configured login subtree", tci.ErrProtocolChanged)
	}

	contract := loginContract{action: action, hidden: make(url.Values)}
	for _, input := range elements(best, "input") {
		if insideInertContent(input) || hasAttribute(input, "disabled") {
			continue
		}
		name, named := attribute(input, "name")
		name = strings.TrimSpace(name)
		if !named || name == "" {
			continue
		}
		typeValue, _ := attribute(input, "type")
		typeValue = strings.ToLower(strings.TrimSpace(typeValue))
		identifier := fieldIdentifier(input)
		switch {
		case !effectivelyHidden(input) && (typeValue == "text" || typeValue == "email") && (identifier == "username" || (contract.usernameName == "" && strings.Contains(identifier, "user"))):
			contract.usernameName = name
		case !effectivelyHidden(input) && typeValue == "password" && (identifier == "password" || contract.passwordName == ""):
			contract.passwordName = name
		case !effectivelyHidden(input) && typeValue != "hidden" && (identifier == "captchacode" || (contract.captchaName == "" && strings.Contains(identifier, "captcha"))):
			contract.captchaName = name
		case identifier == "csrftoken" || (contract.csrfName == "" && strings.Contains(identifier, "csrf")):
			contract.csrfName = name
		}
		if typeValue == "hidden" {
			value, _ := attribute(input, "value")
			contract.hidden.Add(name, value)
		}
	}

	if contract.usernameName == "" || contract.passwordName == "" || contract.captchaName == "" || contract.csrfName == "" {
		return loginContract{}, fmt.Errorf("%w: required login fields were not found", tci.ErrProtocolChanged)
	}
	if contract.usernameName == contract.passwordName || contract.usernameName == contract.captchaName ||
		contract.usernameName == contract.csrfName || contract.passwordName == contract.captchaName ||
		contract.passwordName == contract.csrfName || contract.captchaName == contract.csrfName {
		return loginContract{}, fmt.Errorf("%w: login field names overlap", tci.ErrProtocolChanged)
	}
	csrfValues := contract.hidden[contract.csrfName]
	if len(csrfValues) != 1 || strings.TrimSpace(csrfValues[0]) == "" {
		return loginContract{}, fmt.Errorf("%w: CSRF token is missing", tci.ErrProtocolChanged)
	}

	for _, image := range elements(best, "img") {
		if effectivelyHidden(image) {
			continue
		}
		source, ok := attribute(image, "src")
		if !ok || strings.TrimSpace(source) == "" {
			continue
		}
		identifier := fieldIdentifier(image)
		if strings.Contains(strings.ToLower(source), "securimage") || strings.Contains(identifier, "captcha") {
			contract.captchaURL, err = client.resolve(documentURL, source)
			if err != nil {
				return loginContract{}, err
			}
			break
		}
	}
	if contract.captchaURL == nil {
		return loginContract{}, fmt.Errorf("%w: Securimage challenge was not found", tci.ErrProtocolChanged)
	}
	securimageRoot := path.Join(client.baseURL.Path, "securimage")
	if !pathWithinSubtree(securimageRoot, contract.captchaURL.Path) {
		return loginContract{}, fmt.Errorf("%w: CAPTCHA URL left the configured Securimage subtree", tci.ErrProtocolChanged)
	}
	return contract, nil
}

func pathWithinSubtree(rootPath, candidatePath string) bool {
	root := path.Clean("/" + strings.TrimPrefix(rootPath, "/"))
	candidate := path.Clean("/" + strings.TrimPrefix(candidatePath, "/"))
	if root == "/" {
		return strings.HasPrefix(candidate, "/")
	}
	return candidate == root || strings.HasPrefix(candidate, root+"/")
}

func loginFormScore(form *html.Node) int {
	score := 0
	for _, input := range elements(form, "input") {
		typeValue, _ := attribute(input, "type")
		if effectivelyHidden(input) || strings.EqualFold(strings.TrimSpace(typeValue), "hidden") {
			continue
		}
		identifier := fieldIdentifier(input)
		switch {
		case strings.EqualFold(typeValue, "password"):
			score += 3
		case identifier == "username":
			score += 2
		case identifier == "captchacode" || strings.Contains(identifier, "captcha"):
			score += 2
		case identifier == "csrftoken" || strings.Contains(identifier, "csrf"):
			score++
		}
	}
	return score
}

func containsLoginForm(document *html.Node) bool {
	for _, form := range elements(document, "form") {
		if !effectivelyHidden(form) && loginFormScore(form) >= 4 {
			return true
		}
	}
	return false
}

func hasAuthenticatedMarker(document *html.Node, documentURL *url.URL) bool {
	if documentURL == nil {
		return false
	}
	for _, anchor := range elements(document, "a") {
		if effectivelyHidden(anchor) || hasAttribute(anchor, "disabled") {
			continue
		}
		reference, present := attribute(anchor, "href")
		if present && observedLogoutTarget(documentURL, reference) {
			return true
		}
	}
	for _, form := range elements(document, "form") {
		if effectivelyHidden(form) || hasAttribute(form, "disabled") || !hasVisibleSubmitter(form) {
			continue
		}
		reference, present := attribute(form, "action")
		if present && observedLogoutTarget(documentURL, reference) {
			return true
		}
	}
	return false
}

func observedLogoutTarget(documentURL *url.URL, reference string) bool {
	parsed, err := url.Parse(strings.TrimSpace(reference))
	if err != nil || parsed.String() == "" {
		return false
	}
	target := documentURL.ResolveReference(parsed)
	return sameOrigin(documentURL, target) && hasExactLogoutPathSegment(target.Path)
}

func hasExactLogoutPathSegment(targetPath string) bool {
	for _, segment := range strings.Split(strings.ToLower(targetPath), "/") {
		switch segment {
		case "logout", "signout", "log-out", "sign-out":
			return true
		}
	}
	return false
}

func hasVisibleSubmitter(form *html.Node) bool {
	for _, tag := range []string{"button", "input"} {
		for _, control := range elements(form, tag) {
			if effectivelyHidden(control) || hasAttribute(control, "disabled") {
				continue
			}
			typeName, present := attribute(control, "type")
			typeName = strings.ToLower(strings.TrimSpace(typeName))
			if tag == "button" && (!present || typeName == "" || typeName == "submit") {
				return true
			}
			if tag == "input" && (typeName == "submit" || typeName == "image") {
				return true
			}
		}
	}
	return false
}

func classifyLoginRejection(document *html.Node) error {
	text := strings.ToLower(nodeText(document))
	for _, marker := range []string{
		"invalid captcha",
		"incorrect captcha",
		"captcha is invalid",
		"captcha is incorrect",
		"captcha error",
		"invalid security code",
		"incorrect security code",
		"کد امنیتی اشتباه",
		"کد امنیتی نامعتبر",
		"کد امنیتی صحیح نیست",
		"عبارت امنیتی اشتباه",
		"عبارت امنیتی نامعتبر",
	} {
		if strings.Contains(text, marker) {
			return tci.ErrCaptchaRejected
		}
	}
	return tci.ErrAuthRejected
}

func cloneValues(source url.Values) url.Values {
	cloned := make(url.Values, len(source))
	for key, values := range source {
		cloned[key] = append([]string(nil), values...)
	}
	return cloned
}

func canonicalValues(values url.Values) string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var builder strings.Builder
	for _, key := range keys {
		builder.WriteString(url.QueryEscape(key))
		builder.WriteByte('=')
		for _, value := range values[key] {
			builder.WriteString(url.QueryEscape(value))
			builder.WriteByte(',')
		}
		builder.WriteByte('&')
	}
	return builder.String()
}

func requireDocument(payload []byte) (*html.Node, error) {
	document, err := parseDocument(payload)
	if err != nil {
		return nil, err
	}
	if document == nil {
		return nil, errors.New("ftth: empty HTML document")
	}
	return document, nil
}
