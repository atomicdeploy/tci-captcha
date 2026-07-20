package ftth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"

	tci "github.com/atomicdeploy/tci-captcha"
	"golang.org/x/net/html"
)

var amountPattern = regexp.MustCompile(`(?i)([0-9][0-9,.]*)\s*(تومان|ریال|ريال|irr|rial|toman)`)

const maximumDiscoveredOffers = 256

type purchaseContract struct {
	offer     tci.Addon
	action    *url.URL
	fields    url.Values
	sourceURL *url.URL
}

func (contract purchaseContract) clone() purchaseContract {
	contract.action = cloneURL(contract.action)
	contract.sourceURL = cloneURL(contract.sourceURL)
	contract.fields = cloneValues(contract.fields)
	return contract
}

// ListAddons discovers extra-volume offers from forms advertised by the
// authenticated portal. Discovery performs GET requests only; it never submits
// an order form.
func (client *Client) ListAddons(ctx context.Context) ([]tci.Addon, error) {
	if ctx == nil {
		return nil, errors.New("ftth: context must not be nil")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := client.beginOperation(ctx); err != nil {
		return nil, err
	}
	defer client.endOperation()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return client.listAddons(ctx)
}

func (client *Client) listAddons(ctx context.Context) ([]tci.Addon, error) {
	snapshot := client.snapshot()
	if !snapshot.authenticated || snapshot.pageURL == nil || len(snapshot.pageHTML) == 0 {
		return nil, tci.ErrSessionExpired
	}

	document, err := requireDocument(snapshot.pageHTML)
	if err != nil {
		return nil, err
	}
	if containsLoginForm(document) {
		client.expireSession()
		return nil, tci.ErrSessionExpired
	}
	contracts := client.parsePurchaseContracts(document, snapshot.pageURL)

	for _, link := range client.discoverReadOnlyAddonLinks(document, snapshot.pageURL) {
		headers := make(http.Header)
		headers.Set("Referer", snapshot.pageURL.String())
		page, requestErr := client.send(ctx, http.MethodGet, link, nil, headers, client.htmlLimit)
		if requestErr != nil {
			if len(contracts) == 0 {
				return nil, requestErr
			}
			continue
		}
		if statusErr := statusError(page.status, false); statusErr != nil {
			if errors.Is(statusErr, tci.ErrSessionExpired) {
				client.expireSession()
				return nil, tci.ErrSessionExpired
			}
			if len(contracts) == 0 {
				return nil, fmt.Errorf("ftth: fetch add-on page: %w", statusErr)
			}
			continue
		}
		pageDocument, parseErr := requireDocument(page.body)
		if parseErr != nil {
			if len(contracts) == 0 {
				return nil, parseErr
			}
			continue
		}
		if containsLoginForm(pageDocument) {
			client.expireSession()
			return nil, tci.ErrSessionExpired
		}
		contracts = append(contracts, client.parsePurchaseContracts(pageDocument, page.url)...)
	}

	contracts, err = uniqueContracts(contracts)
	if err != nil {
		return nil, err
	}
	if len(contracts) == 0 {
		return nil, fmt.Errorf("%w: no explicit add-on order forms were advertised by the portal", tci.ErrUnsupported)
	}

	client.stateMu.Lock()
	if !client.state.authenticated || client.state.generation != snapshot.generation {
		client.stateMu.Unlock()
		return nil, tci.ErrSessionExpired
	}
	client.state.offers = make(map[string]purchaseContract, len(contracts))
	for _, contract := range contracts {
		client.state.offers[contract.offer.ID] = contract.clone()
	}
	client.stateMu.Unlock()

	offers := make([]tci.Addon, 0, len(contracts))
	for _, contract := range contracts {
		offers = append(offers, contract.offer)
	}
	sort.SliceStable(offers, func(left, right int) bool {
		return offers[left].ID < offers[right].ID
	})
	return offers, nil
}

func (client *Client) parsePurchaseContracts(document *html.Node, documentURL *url.URL) []purchaseContract {
	if documentHasUnsafeFormSemantics(document) {
		return nil
	}
	var contracts []purchaseContract
	for _, form := range elements(document, "form") {
		if len(contracts) >= maximumDiscoveredOffers {
			break
		}
		if effectivelyHidden(form) {
			continue
		}
		method, _ := attribute(form, "method")
		if !strings.EqualFold(strings.TrimSpace(method), "post") || formHasPassword(form) || !formSupportsExactSubmission(form) {
			continue
		}
		actionReference, actionPresent := attribute(form, "action")
		if !actionPresent {
			// An omitted action is a valid HTML default, but requiring the
			// attribute keeps state-changing behavior explicitly observable.
			continue
		}
		descriptor := strings.ToLower(nodeText(form) + " " + actionReference + " " + elementDescriptor(form))
		if !looksLikeAddonContract(descriptor) {
			continue
		}
		action, err := client.resolve(documentURL, actionReference)
		if err != nil {
			continue
		}
		baseFields, safe := successfulDefaultControls(form)
		if !safe {
			continue
		}
		// A quote can describe only one independently selectable offer
		// dimension. Retaining browser defaults from a second select/radio
		// group could submit a combination whose total volume or price is not
		// represented by the selected option's label, so reject the whole form.
		if hasMultipleActiveChoiceGroups(form) {
			continue
		}
		submitName, submitValue, submitOK := explicitSubmitControl(form)
		if !submitOK {
			continue
		}
		if submitName != "" {
			baseFields.Set(submitName, submitValue)
		}

		selections := offerSelections(form)
		if len(selections) == 0 {
			selections = []offerSelection{{
				id:    recognizedHiddenOfferID(baseFields),
				label: nodeText(form),
			}}
		}
		for _, selection := range selections {
			if len(contracts) >= maximumDiscoveredOffers {
				break
			}
			fields := cloneValues(baseFields)
			if selection.field != "" {
				fields.Set(selection.field, selection.value)
			}
			label := collapseSpace(selection.label)
			if label == "" && selection.field == "" {
				label = collapseSpace(nodeText(form))
			}
			id := strings.TrimSpace(selection.id)
			if !validObservedOfferID(id) || label == "" {
				continue
			}
			offer, offerOK := addonFromLabel(id, label)
			if !offerOK || offer.Volume == "" || offer.Amount == "" || offer.Currency == "" {
				continue
			}
			contract := purchaseContract{
				offer:     offer,
				action:    action,
				fields:    fields,
				sourceURL: cloneURL(documentURL),
			}
			contracts = append(contracts, contract)
		}
	}
	return contracts
}

func formHasPassword(form *html.Node) bool {
	for _, input := range elements(form, "input") {
		if insideInertContent(input) || hasAttribute(input, "disabled") {
			continue
		}
		typeValue, _ := attribute(input, "type")
		if strings.EqualFold(strings.TrimSpace(typeValue), "password") {
			return true
		}
	}
	return false
}

func documentHasUnsafeFormSemantics(document *html.Node) bool {
	if len(elements(document, "base")) != 0 {
		return true
	}
	for _, tag := range []string{"button", "fieldset", "input", "object", "output", "select", "textarea"} {
		for _, control := range elements(document, tag) {
			if hasAttribute(control, "form") {
				return true
			}
		}
	}
	return false
}

func formSupportsExactSubmission(form *html.Node) bool {
	if charset, present := attribute(form, "accept-charset"); present && !onlyUTF8Charset(charset) {
		return false
	}
	if enctype, present := attribute(form, "enctype"); present &&
		!strings.EqualFold(strings.TrimSpace(enctype), "application/x-www-form-urlencoded") {
		return false
	}
	if len(elements(form, "form")) != 1 {
		return false
	}
	for _, tag := range []string{"object", "keygen"} {
		for _, control := range elements(form, tag) {
			if !insideInertContent(control) && !hasAttribute(control, "disabled") {
				return false
			}
		}
	}
	for _, fieldset := range elements(form, "fieldset") {
		if !insideInertContent(fieldset) && hasAttribute(fieldset, "disabled") {
			return false
		}
	}
	for _, optgroup := range elements(form, "optgroup") {
		if !insideInertContent(optgroup) && hasAttribute(optgroup, "disabled") {
			return false
		}
	}
	for _, selectNode := range elements(form, "select") {
		if !insideInertContent(selectNode) && !hasAttribute(selectNode, "disabled") && hasAttribute(selectNode, "multiple") {
			return false
		}
	}
	for _, input := range elements(form, "input") {
		if !insideInertContent(input) && !hasAttribute(input, "disabled") && hasAttribute(input, "dirname") {
			return false
		}
	}
	for _, textarea := range elements(form, "textarea") {
		if insideInertContent(textarea) || hasAttribute(textarea, "disabled") {
			continue
		}
		if hasAttribute(textarea, "dirname") || hasAttribute(textarea, "name") || hasAttribute(textarea, "required") {
			return false
		}
	}
	for _, tag := range []string{"input", "button"} {
		for _, control := range elements(form, tag) {
			if insideInertContent(control) || hasAttribute(control, "disabled") || !isSubmitControl(control) {
				continue
			}
			for _, override := range []string{"formaction", "formenctype", "formmethod", "formnovalidate", "formtarget"} {
				if hasAttribute(control, override) {
					return false
				}
			}
		}
	}
	return true
}

func onlyUTF8Charset(value string) bool {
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

func insideInertContent(node *html.Node) bool {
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

func isSubmitControl(control *html.Node) bool {
	if control == nil || control.Type != html.ElementNode {
		return false
	}
	typeValue, present := attribute(control, "type")
	typeValue = strings.ToLower(strings.TrimSpace(typeValue))
	switch strings.ToLower(control.Data) {
	case "button":
		return !present || typeValue == "" || typeValue == "submit"
	case "input":
		return typeValue == "submit" || typeValue == "image"
	default:
		return false
	}
}

func looksLikeAddonContract(value string) bool {
	return containsAny(strings.ToLower(value),
		"addon", "add-on", "extra volume", "extra traffic", "top up", "top-up",
		"package", "bundle", "buy", "purchase", "order",
		"حجم اضافه", "افزایش حجم", "افزايش حجم", "ترافیک اضافه", "ترافيک اضافه", "بسته", "خرید", "خريد", "سفارش")
}

func successfulDefaultControls(form *html.Node) (url.Values, bool) {
	values := make(url.Values)
	radioSeen := make(map[string]bool)
	radioRequired := make(map[string]bool)
	for _, input := range elements(form, "input") {
		if insideInertContent(input) || hasAttribute(input, "disabled") {
			continue
		}
		name, _ := attribute(input, "name")
		name = strings.TrimSpace(name)
		typeValue, _ := attribute(input, "type")
		typeValue = strings.ToLower(strings.TrimSpace(typeValue))
		value, _ := attribute(input, "value")
		switch typeValue {
		case "", "text", "search", "email", "url", "number", "range", "tel", "date", "month", "week", "time", "datetime-local", "color":
			if hasAttribute(input, "required") && strings.TrimSpace(value) == "" {
				return nil, false
			}
			if name != "" {
				values.Add(name, value)
			}
		case "hidden":
			if name != "" {
				values.Add(name, value)
			}
		case "checkbox":
			checked := hasAttribute(input, "checked")
			if hasAttribute(input, "required") && !checked {
				return nil, false
			}
			if name != "" && checked {
				if value == "" {
					value = "on"
				}
				values.Add(name, value)
			}
		case "radio":
			if name == "" {
				if hasAttribute(input, "required") {
					return nil, false
				}
				continue
			}
			if hasAttribute(input, "required") {
				radioRequired[name] = true
			}
			if hasAttribute(input, "checked") {
				if radioSeen[name] {
					return nil, false
				}
				radioSeen[name] = true
				if value == "" {
					value = "on"
				}
				values.Add(name, value)
			}
		case "button", "reset", "submit":
			// Only the explicitly selected submitter is added below.
		case "password", "file", "image":
			return nil, false
		default:
			return nil, false
		}
	}
	for name := range radioRequired {
		if !radioSeen[name] {
			return nil, false
		}
	}
	for _, selectNode := range elements(form, "select") {
		if insideInertContent(selectNode) || hasAttribute(selectNode, "disabled") {
			continue
		}
		name, _ := attribute(selectNode, "name")
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		var selected []*html.Node
		options := elements(selectNode, "option")
		for _, option := range options {
			if hasAttribute(option, "selected") {
				selected = append(selected, option)
			}
		}
		if len(selected) > 1 {
			return nil, false
		}
		if len(selected) == 0 && len(options) > 0 {
			selected = append(selected, options[0])
		}
		for _, option := range selected {
			if hasAttribute(option, "disabled") {
				return nil, false
			}
			value, ok := attribute(option, "value")
			if !ok {
				return nil, false
			}
			if hasAttribute(selectNode, "required") && value == "" {
				return nil, false
			}
			values.Add(name, value)
		}
		if hasAttribute(selectNode, "required") && len(selected) == 0 {
			return nil, false
		}
	}
	return values, true
}

func explicitSubmitControl(form *html.Node) (string, string, bool) {
	type submit struct {
		name       string
		value      string
		descriptor string
	}
	var controls []submit
	for _, input := range elements(form, "input") {
		if effectivelyHidden(input) || hasAttribute(input, "disabled") {
			continue
		}
		typeValue, _ := attribute(input, "type")
		if !strings.EqualFold(strings.TrimSpace(typeValue), "submit") {
			continue
		}
		name, _ := attribute(input, "name")
		value, valuePresent := attribute(input, "value")
		if strings.TrimSpace(name) != "" && !valuePresent {
			return "", "", false
		}
		controls = append(controls, submit{name: name, value: value, descriptor: strings.ToLower(name + " " + value)})
	}
	for _, button := range elements(form, "button") {
		if effectivelyHidden(button) || hasAttribute(button, "disabled") {
			continue
		}
		typeValue, present := attribute(button, "type")
		if present && !strings.EqualFold(strings.TrimSpace(typeValue), "submit") {
			continue
		}
		name, _ := attribute(button, "name")
		value, valuePresent := attribute(button, "value")
		if strings.TrimSpace(name) != "" && !valuePresent {
			return "", "", false
		}
		controls = append(controls, submit{name: name, value: value, descriptor: strings.ToLower(name + " " + value + " " + nodeText(button))})
	}
	if len(controls) == 0 {
		// The form itself is an explicit POST contract and Enter/default
		// submission carries no submit-button field.
		return "", "", true
	}
	if len(controls) == 1 {
		return controls[0].name, controls[0].value, true
	}
	var chosen *submit
	for index := range controls {
		if containsAny(controls[index].descriptor, "buy", "purchase", "order", "confirm", "خرید", "خريد", "سفارش", "تایید", "تاييد") {
			if chosen != nil {
				return "", "", false
			}
			chosen = &controls[index]
		}
	}
	if chosen == nil {
		return "", "", false
	}
	return chosen.name, chosen.value, true
}

type offerSelection struct {
	id    string
	field string
	value string
	label string
}

func hasMultipleActiveChoiceGroups(form *html.Node) bool {
	groups := 0
	for _, selectNode := range elements(form, "select") {
		if insideInertContent(selectNode) || hasAttribute(selectNode, "disabled") {
			continue
		}
		name, _ := attribute(selectNode, "name")
		if strings.TrimSpace(name) == "" {
			continue
		}
		hasOption := false
		for _, option := range elements(selectNode, "option") {
			if insideInertContent(option) || hasAttribute(option, "disabled") {
				continue
			}
			hasOption = true
			break
		}
		if !hasOption {
			continue
		}
		groups++
		if groups > 1 {
			return true
		}
	}

	radioGroups := make(map[string]struct{})
	for _, input := range elements(form, "input") {
		if insideInertContent(input) || hasAttribute(input, "disabled") {
			continue
		}
		typeValue, _ := attribute(input, "type")
		if !strings.EqualFold(strings.TrimSpace(typeValue), "radio") {
			continue
		}
		name, _ := attribute(input, "name")
		if strings.TrimSpace(name) == "" {
			continue
		}
		if _, exists := radioGroups[name]; exists {
			continue
		}
		radioGroups[name] = struct{}{}
		groups++
		if groups > 1 {
			return true
		}
	}
	return false
}

func offerSelections(form *html.Node) []offerSelection {
	var selections []offerSelection
	for _, selectNode := range elements(form, "select") {
		if effectivelyHidden(selectNode) || hasAttribute(selectNode, "disabled") {
			continue
		}
		name, _ := attribute(selectNode, "name")
		if strings.TrimSpace(name) == "" || !looksLikeOfferField(name+" "+elementDescriptor(selectNode)) {
			continue
		}
		for _, option := range elements(selectNode, "option") {
			if effectivelyHidden(option) || hasAttribute(option, "disabled") {
				continue
			}
			value, valuePresent := attribute(option, "value")
			label := collapseSpace(nodeText(option))
			if !valuePresent || strings.TrimSpace(value) == "" {
				continue
			}
			selections = append(selections, offerSelection{id: value, field: name, value: value, label: label})
		}
	}
	for _, input := range elements(form, "input") {
		if effectivelyHidden(input) || hasAttribute(input, "disabled") {
			continue
		}
		typeValue, _ := attribute(input, "type")
		if !strings.EqualFold(strings.TrimSpace(typeValue), "radio") {
			continue
		}
		name, _ := attribute(input, "name")
		value, _ := attribute(input, "value")
		if name == "" || value == "" || !looksLikeOfferField(name+" "+elementDescriptor(input)) {
			continue
		}
		label := associatedLabel(form, input)
		selections = append(selections, offerSelection{id: value, field: name, value: value, label: label})
	}
	return selections
}

func looksLikeOfferField(value string) bool {
	normalized := strings.ToLower(value)
	return containsAny(normalized, "offer", "package", "plan", "product", "bundle", "addon", "service", "volume", "traffic", "بسته", "حجم", "ترافیک", "ترافيک")
}

func associatedLabel(form, input *html.Node) string {
	id, _ := attribute(input, "id")
	if id != "" {
		for _, label := range elements(form, "label") {
			forValue, _ := attribute(label, "for")
			if forValue == id {
				return nodeText(label)
			}
		}
	}
	if input.Parent != nil {
		return nodeText(input.Parent)
	}
	return ""
}

func recognizedHiddenOfferID(values url.Values) string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if looksLikeOfferField(key) && len(values[key]) == 1 && strings.TrimSpace(values[key][0]) != "" {
			return values[key][0]
		}
	}
	return ""
}

func addonFromLabel(id, label string) (tci.Addon, bool) {
	label = collapseSpace(label)
	addon := tci.Addon{ID: id, Name: label, Description: label}
	normalized := normalizeDigits(label)
	if match := quantityPattern.FindString(normalized); match != "" {
		addon.Volume = collapseSpace(match)
	}
	amounts := make(map[string][2]string)
	for _, match := range amountPattern.FindAllStringSubmatch(normalized, -1) {
		amount := strings.ReplaceAll(match[1], ",", "")
		currency := "IRR"
		switch strings.ToLower(match[2]) {
		case "تومان", "toman":
			currency = "IRT"
		}
		amounts[amount+"\x00"+currency] = [2]string{amount, currency}
	}
	if len(amounts) != 1 {
		return tci.Addon{}, false
	}
	for _, parsed := range amounts {
		addon.Amount = parsed[0]
		addon.Currency = parsed[1]
	}
	labelRunes := []rune(label)
	if len(labelRunes) > 200 {
		addon.Name = string(labelRunes[:200])
	}
	if len(labelRunes) > 512 {
		addon.Description = string(labelRunes[:512])
	}
	if addon.Name == "" {
		addon.Name = id
	}
	return addon, true
}

func validObservedOfferID(value string) bool {
	if value == "" || strings.TrimSpace(value) != value || len(value) > 256 {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func uniqueContracts(input []purchaseContract) ([]purchaseContract, error) {
	seen := make(map[string]purchaseContract, len(input))
	result := make([]purchaseContract, 0, len(input))
	for _, contract := range input {
		id := contract.offer.ID
		if existing, exists := seen[id]; exists {
			if existing.offer != contract.offer || existing.action.String() != contract.action.String() ||
				canonicalValues(existing.fields) != canonicalValues(contract.fields) {
				return nil, fmt.Errorf("%w: conflicting forms use offer ID %q", tci.ErrProtocolChanged, id)
			}
			continue
		}
		seen[id] = contract
		result = append(result, contract)
		if len(result) > maximumDiscoveredOffers {
			return nil, fmt.Errorf("%w: too many add-on offers", tci.ErrProtocolChanged)
		}
	}
	return result, nil
}

func (client *Client) discoverReadOnlyAddonLinks(document *html.Node, documentURL *url.URL) []*url.URL {
	seen := make(map[string]struct{})
	var links []*url.URL
	for _, anchor := range elements(document, "a") {
		if len(links) >= maximumDiscoveryPages {
			break
		}
		href, ok := attribute(anchor, "href")
		if !ok || strings.TrimSpace(href) == "" {
			continue
		}
		descriptor := strings.ToLower(nodeText(anchor) + " " + elementDescriptor(anchor))
		if !containsAny(descriptor, "addon", "add-on", "extra volume", "extra traffic", "package", "bundle", "حجم اضافه", "افزایش حجم", "افزايش حجم", "ترافیک اضافه", "ترافيک اضافه", "بسته") {
			continue
		}
		resolved, err := client.resolve(documentURL, href)
		if err != nil || unsafeDiscoveryURL(resolved) {
			continue
		}
		key := resolved.String()
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		links = append(links, resolved)
	}
	return links
}

func unsafeDiscoveryURL(target *url.URL) bool {
	value := strings.ToLower(target.EscapedPath() + "?" + target.RawQuery)
	return containsAny(value,
		"/buy", "/order", "/purchase", "/checkout", "/payment", "/delete", "/cancel", "/logout",
		"action=buy", "action=order", "action=purchase", "action=delete", "confirm=", "token=")
}
