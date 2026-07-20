package legacy

import (
	"bytes"
	"fmt"
	"net/url"
	"path"
	"strings"
	"unicode"

	tci "github.com/atomicdeploy/tci-captcha"
	"golang.org/x/net/html"
)

type loginContract struct {
	action     *url.URL
	captchaURL *url.URL
	redirect   string
	sourcePage *url.URL
}

func parseHTML(body []byte) (*html.Node, error) {
	doc, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("%w: parse HTML: %v", tci.ErrProtocolChanged, err)
	}
	return doc, nil
}

func walk(n *html.Node, visit func(*html.Node) bool) *html.Node {
	if n == nil {
		return nil
	}
	stack := []*html.Node{n}
	for len(stack) > 0 {
		current := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if visit(current) {
			return current
		}
		for child := current.LastChild; child != nil; child = child.PrevSibling {
			stack = append(stack, child)
		}
	}
	return nil
}

func collect(n *html.Node, match func(*html.Node) bool) []*html.Node {
	var nodes []*html.Node
	if n == nil {
		return nodes
	}
	stack := []*html.Node{n}
	for len(stack) > 0 {
		current := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if match(current) {
			nodes = append(nodes, current)
		}
		for child := current.LastChild; child != nil; child = child.PrevSibling {
			stack = append(stack, child)
		}
	}
	return nodes
}

func element(n *html.Node, name string) bool {
	return n != nil && n.Type == html.ElementNode && strings.EqualFold(n.Data, name)
}

func attr(n *html.Node, name string) (string, bool) {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, name) {
			return a.Val, true
		}
	}
	return "", false
}

func hasAttr(n *html.Node, name string) bool {
	_, ok := attr(n, name)
	return ok
}

func descendantInput(form *html.Node, name string) (*html.Node, bool) {
	n := walk(form, func(candidate *html.Node) bool {
		if !element(candidate, "input") || effectivelyHidden(candidate) {
			return false
		}
		value, ok := attr(candidate, "name")
		return ok && value == name
	})
	return n, n != nil
}

func descendantVisibleInput(form *html.Node, name string) (*html.Node, bool) {
	n := walk(form, func(candidate *html.Node) bool {
		if !element(candidate, "input") || effectivelyHidden(candidate) || isHiddenInput(candidate) {
			return false
		}
		value, ok := attr(candidate, "name")
		return ok && value == name
	})
	return n, n != nil
}

func loginForm(doc *html.Node) (*html.Node, bool) {
	forms := loginForms(doc)
	if len(forms) == 0 {
		return nil, false
	}
	return forms[0], true
}

func loginForms(doc *html.Node) []*html.Node {
	forms := collect(doc, func(n *html.Node) bool { return element(n, "form") })
	matching := make([]*html.Node, 0, len(forms))
	for _, form := range forms {
		if effectivelyHidden(form) {
			continue
		}
		username, usernameOK := uniqueLoginInput(form, "username", "", "text", "email")
		password, passwordOK := uniqueLoginInput(form, "password", "password")
		captchaInput, captchaOK := uniqueLoginInput(form, "captcha", "", "text")
		if usernameOK && passwordOK && captchaOK && username != password && username != captchaInput && password != captchaInput {
			matching = append(matching, form)
		}
	}
	return matching
}

func uniqueLoginInput(form *html.Node, name string, allowedTypes ...string) (*html.Node, bool) {
	var candidates []*html.Node
	for _, candidate := range collect(form, func(n *html.Node) bool { return element(n, "input") }) {
		if insideInertHTML(candidate) || hasAttr(candidate, "disabled") {
			continue
		}
		value, ok := attr(candidate, "name")
		if ok && value == name {
			candidates = append(candidates, candidate)
		}
	}
	if len(candidates) != 1 || effectivelyHidden(candidates[0]) || isHiddenInput(candidates[0]) {
		return nil, false
	}
	typeName, _ := attr(candidates[0], "type")
	typeName = strings.ToLower(strings.TrimSpace(typeName))
	for _, allowed := range allowedTypes {
		if typeName == allowed {
			return candidates[0], true
		}
	}
	return nil, false
}

func (c *Client) parseLoginContract(doc *html.Node, pageURL *url.URL) (loginContract, bool, error) {
	forms := loginForms(doc)
	if len(forms) == 0 {
		return loginContract{}, false, nil
	}
	if len(forms) != 1 {
		return loginContract{}, true, fmt.Errorf("%w: multiple visible login forms were found", tci.ErrProtocolChanged)
	}
	form := forms[0]
	method, ok := attr(form, "method")
	if !ok || !strings.EqualFold(strings.TrimSpace(method), "post") {
		return loginContract{}, true, fmt.Errorf("%w: login form is not POST", tci.ErrProtocolChanged)
	}
	actionRef, ok := attr(form, "action")
	if !ok || strings.TrimSpace(actionRef) == "" {
		return loginContract{}, true, fmt.Errorf("%w: login form action is missing", tci.ErrProtocolChanged)
	}
	action, err := c.resolveObserved(pageURL, actionRef)
	if err != nil {
		return loginContract{}, true, err
	}
	if !validLoginAction(c.base, action) {
		return loginContract{}, true, fmt.Errorf("%w: login form action is outside the observed login-token path", tci.ErrProtocolChanged)
	}
	if charset, present := attr(form, "accept-charset"); present && !legacyOnlyUTF8Charset(charset) {
		return loginContract{}, true, fmt.Errorf("%w: login form uses an unsupported character encoding", tci.ErrProtocolChanged)
	}
	if enctype, present := attr(form, "enctype"); present &&
		!strings.EqualFold(strings.TrimSpace(enctype), "application/x-www-form-urlencoded") {
		return loginContract{}, true, fmt.Errorf("%w: login form uses an unsupported encoding type", tci.ErrProtocolChanged)
	}
	if hasExtraRequiredLoginControl(form) {
		return loginContract{}, true, fmt.Errorf("%w: login form requires an unsupported field", tci.ErrProtocolChanged)
	}
	images := collect(doc, func(n *html.Node) bool {
		id, ok := attr(n, "id")
		return element(n, "img") && !effectivelyHidden(n) && ok && id == "loginCaptchaImage"
	})
	if len(images) != 1 || !descendsFrom(images[0], form) {
		return loginContract{}, true, fmt.Errorf("%w: login captcha image is missing, ambiguous, or outside the login form", tci.ErrProtocolChanged)
	}
	image := images[0]
	imageRef, ok := attr(image, "src")
	if !ok || strings.TrimSpace(imageRef) == "" {
		return loginContract{}, true, fmt.Errorf("%w: login captcha source is missing", tci.ErrProtocolChanged)
	}
	captchaURL, err := c.resolveObserved(pageURL, imageRef)
	if err != nil {
		return loginContract{}, true, err
	}
	redirect := ""
	if input, ok := descendantInput(form, "redirect"); ok {
		redirect, _ = attr(input, "value")
	}
	return loginContract{action: action, captchaURL: captchaURL, redirect: redirect, sourcePage: pageURL}, true, nil
}

func validLoginAction(base, action *url.URL) bool {
	if base == nil || action == nil || action.RawQuery != "" || action.Fragment != "" {
		return false
	}
	loginRoot := path.Join(base.Path, "login")
	candidate := path.Clean(action.Path)
	prefix := strings.TrimSuffix(path.Clean(loginRoot), "/") + "/"
	if !strings.HasPrefix(candidate, prefix) {
		return false
	}
	opaque := strings.TrimPrefix(candidate, prefix)
	return opaque != "" && opaque != "." && opaque != ".." && !strings.Contains(opaque, "/")
}

func legacyOnlyUTF8Charset(value string) bool {
	value = strings.ReplaceAll(value, ",", " ")
	charsets := strings.Fields(value)
	if len(charsets) == 0 {
		return false
	}
	for _, charset := range charsets {
		normalized := strings.ToLower(strings.ReplaceAll(charset, "_", "-"))
		if normalized != "utf-8" && normalized != "utf8" {
			return false
		}
	}
	return true
}

func hasExtraRequiredLoginControl(form *html.Node) bool {
	known := map[string]struct{}{
		"LoginFromWeb": {},
		"captcha":      {},
		"password":     {},
		"redirect":     {},
		"username":     {},
	}
	for _, tag := range []string{"button", "input", "select", "textarea"} {
		for _, control := range collect(form, func(n *html.Node) bool { return element(n, tag) }) {
			if insideInertHTML(control) || hasAttr(control, "disabled") || !hasAttr(control, "required") {
				continue
			}
			if isHiddenInput(control) {
				continue
			}
			name, _ := attr(control, "name")
			if _, allowed := known[name]; !allowed {
				return true
			}
		}
	}
	return false
}

func descendsFrom(node, ancestor *html.Node) bool {
	for current := node; current != nil; current = current.Parent {
		if current == ancestor {
			return true
		}
	}
	return false
}

func insideInertHTML(node *html.Node) bool {
	for current := node; current != nil; current = current.Parent {
		if current.Type != html.ElementNode {
			continue
		}
		switch strings.ToLower(current.Data) {
		case "script", "style", "noscript", "template":
			return true
		}
	}
	return false
}

func visibleText(n *html.Node) string {
	var b strings.Builder
	type entry struct {
		node   *html.Node
		hidden bool
	}
	if n == nil {
		return ""
	}
	stack := []entry{{node: n, hidden: effectivelyHidden(n)}}
	for len(stack) > 0 {
		item := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		current, hidden := item.node, item.hidden
		if hidesRenderedContent(current) {
			hidden = true
		}
		if current.Type == html.TextNode && !hidden {
			b.WriteByte(' ')
			b.WriteString(current.Data)
		}
		for child := current.LastChild; child != nil; child = child.PrevSibling {
			stack = append(stack, entry{node: child, hidden: hidden})
		}
	}
	return normalizeSpace(b.String())
}

func hidesRenderedContent(n *html.Node) bool {
	if n == nil || n.Type != html.ElementNode {
		return false
	}
	switch strings.ToLower(n.Data) {
	case "script", "style", "noscript", "template":
		return true
	}
	if hasAttr(n, "hidden") {
		return true
	}
	if value, ok := attr(n, "aria-hidden"); ok && strings.EqualFold(strings.TrimSpace(value), "true") {
		return true
	}
	if value, ok := attr(n, "class"); ok && hiddenUtilityClass(value) {
		return true
	}
	if value, ok := attr(n, "style"); ok && inlineStyleHides(value) {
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

func isHiddenInput(n *html.Node) bool {
	if !element(n, "input") {
		return false
	}
	typeName, _ := attr(n, "type")
	return strings.EqualFold(strings.TrimSpace(typeName), "hidden")
}

func effectivelyHidden(n *html.Node) bool {
	for current := n; current != nil; current = current.Parent {
		if hidesRenderedContent(current) {
			return true
		}
	}
	return false
}

func normalizeSpace(s string) string {
	mapped := strings.Map(func(r rune) rune {
		switch r {
		case '\u200c', '\u200d', '\u200e', '\u200f', '\u202a', '\u202b', '\u202c', '\u202d', '\u202e', '\ufeff':
			return ' '
		case '\u00a0':
			return ' '
		}
		if unicode.IsSpace(r) {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(mapped), " ")
}

func hasAuthenticatedMarker(doc *html.Node, documentURL *url.URL) bool {
	if documentURL == nil {
		return false
	}
	for _, anchor := range collect(doc, func(candidate *html.Node) bool { return element(candidate, "a") }) {
		if effectivelyHidden(anchor) || hasAttr(anchor, "disabled") {
			continue
		}
		reference, present := attr(anchor, "href")
		if present && legacyLogoutTarget(documentURL, reference) {
			return true
		}
	}
	for _, form := range collect(doc, func(candidate *html.Node) bool { return element(candidate, "form") }) {
		if effectivelyHidden(form) || hasAttr(form, "disabled") || !legacyVisibleSubmitter(form) {
			continue
		}
		reference, present := attr(form, "action")
		if present && legacyLogoutTarget(documentURL, reference) {
			return true
		}
	}
	return false
}

func legacyLogoutTarget(documentURL *url.URL, reference string) bool {
	parsed, err := url.Parse(strings.TrimSpace(reference))
	if err != nil || parsed.String() == "" {
		return false
	}
	target := documentURL.ResolveReference(parsed)
	return sameOrigin(documentURL, target) && legacyExactLogoutSegment(target.Path)
}

func legacyExactLogoutSegment(targetPath string) bool {
	for _, segment := range strings.Split(strings.ToLower(targetPath), "/") {
		switch segment {
		case "logout", "signout", "log-out", "sign-out":
			return true
		}
	}
	return false
}

func legacyVisibleSubmitter(form *html.Node) bool {
	for _, control := range collect(form, func(candidate *html.Node) bool {
		return element(candidate, "button") || element(candidate, "input")
	}) {
		if effectivelyHidden(control) || hasAttr(control, "disabled") {
			continue
		}
		typeName, present := attr(control, "type")
		typeName = strings.ToLower(strings.TrimSpace(typeName))
		if element(control, "button") && (!present || typeName == "" || typeName == "submit") {
			return true
		}
		if element(control, "input") && (typeName == "submit" || typeName == "image") {
			return true
		}
	}
	return false
}

func containsAny(s string, needles ...string) bool {
	for _, needle := range needles {
		if strings.Contains(s, needle) {
			return true
		}
	}
	return false
}
