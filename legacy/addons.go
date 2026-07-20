package legacy

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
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

var (
	amountRE       = regexp.MustCompile(`(?i)([0-9۰-۹٠-٩][0-9۰-۹٠-٩\s,٬]*)\s*(ریال|ريال|تومان|irr|rial|toman)`)
	orderIDRE      = regexp.MustCompile(`(?i)(?:شماره\s*سفارش|کد\s*پیگیری|شماره\s*پیگیری|order\s*(?:id|number)|tracking\s*(?:id|code))\s*[:：\-]?\s*([A-Za-z0-9۰-۹٠-٩_-]{3,64})`)
	validOrderIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{2,63}$`)
)

type observedPurchaseForm struct {
	action     *url.URL
	source     *url.URL
	method     string
	fields     url.Values
	actionable bool
	reason     string
}

type discoveredOffer struct {
	addon    tci.Addon
	contract observedPurchaseForm
}

type preparedPurchase struct {
	quote      tci.Quote
	contract   observedPurchaseForm
	generation uint64
}

// ListAddons discovers extra-volume offers through authenticated GET pages. It
// never submits a form, including the public QuickPay captcha form.
func (c *Client) ListAddons(ctx context.Context) ([]tci.Addon, error) {
	release, err := c.beginOperation(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	if err := c.requireAuthenticated(); err != nil {
		return nil, err
	}
	offers, err := c.discoverAddons(ctx)
	if err != nil {
		return nil, err
	}
	addons := make([]tci.Addon, len(offers))
	for i := range offers {
		addons[i] = offers[i].addon
	}
	return addons, nil
}

// PreparePurchase creates a short-lived local quote from one exact observed
// form. It performs no POST and creates no remote order.
func (c *Client) PreparePurchase(ctx context.Context, offerID string) (tci.Quote, error) {
	release, err := c.beginOperation(ctx)
	if err != nil {
		return tci.Quote{}, err
	}
	defer release()
	if err := c.requireAuthenticated(); err != nil {
		return tci.Quote{}, err
	}
	if strings.TrimSpace(offerID) == "" {
		return tci.Quote{}, fmt.Errorf("%w: offer ID is empty", tci.ErrUnsupported)
	}
	c.stateMu.Lock()
	generation := c.generation
	c.stateMu.Unlock()
	offers, err := c.discoverAddons(ctx)
	if err != nil {
		return tci.Quote{}, err
	}
	var match *discoveredOffer
	for i := range offers {
		if offers[i].addon.ID != offerID {
			continue
		}
		if match != nil {
			return tci.Quote{}, fmt.Errorf("%w: offer ID is not unique", tci.ErrProtocolChanged)
		}
		match = &offers[i]
	}
	if match == nil {
		return tci.Quote{}, fmt.Errorf("%w: offer was not present in the observed forms", tci.ErrUnsupported)
	}
	if !match.contract.actionable {
		reason := match.contract.reason
		if reason == "" {
			reason = "observed form is not safely submit-capable"
		}
		return tci.Quote{}, fmt.Errorf("%w: %s", tci.ErrUnsupported, reason)
	}
	if strings.TrimSpace(match.addon.Amount) == "" || strings.TrimSpace(match.addon.Currency) == "" {
		return tci.Quote{}, fmt.Errorf("%w: observed form does not expose an exact price and currency", tci.ErrUnsupported)
	}

	now := c.now()
	quote := tci.Quote{
		Site:       tci.SiteInternet,
		Offer:      match.addon,
		PreparedAt: now,
		ExpiresAt:  now.Add(c.quoteTTL),
	}
	quote.ConfirmationDigest = c.confirmationDigest(quote, match.contract, generation)

	c.stateMu.Lock()
	if c.generation != generation || !c.loggedIn {
		c.stateMu.Unlock()
		return tci.Quote{}, fmt.Errorf("%w: session changed while preparing the purchase", tci.ErrSessionExpired)
	}
	for digest, prepared := range c.prepared {
		if !prepared.quote.ExpiresAt.After(now) {
			delete(c.prepared, digest)
		}
	}
	if len(c.prepared) >= 32 {
		c.stateMu.Unlock()
		return tci.Quote{}, fmt.Errorf("%w: too many outstanding purchase confirmations", tci.ErrUnsupported)
	}
	c.prepared[quote.ConfirmationDigest] = preparedPurchase{
		quote: quote, contract: cloneContract(match.contract), generation: generation,
	}
	c.stateMu.Unlock()
	return quote, nil
}

// ConfirmPurchase submits an exact prepared form at most once. The confirmation
// argument must equal quote.ConfirmationDigest. Any uncertain network or HTML
// outcome returns ErrPurchaseAmbiguous and must not be automatically retried.
func (c *Client) ConfirmPurchase(ctx context.Context, quote tci.Quote, confirmation string) (tci.Receipt, error) {
	release, err := c.beginOperation(ctx)
	if err != nil {
		return tci.Receipt{}, err
	}
	defer release()
	if err := c.requireAuthenticated(); err != nil {
		return tci.Receipt{}, err
	}

	if confirmation == "" || confirmation != quote.ConfirmationDigest {
		return tci.Receipt{}, tci.ErrPurchaseConfirmationRequired
	}

	c.stateMu.Lock()
	prepared, ok := c.prepared[confirmation]
	generation := c.generation
	loggedIn := c.loggedIn
	if ok {
		// Consume before I/O. This is the key at-most-once property: even an
		// ambiguous timeout cannot result in an automatic or caller retry with
		// the same quote.
		delete(c.prepared, confirmation)
	}
	c.stateMu.Unlock()
	if !ok || !sameQuote(prepared.quote, quote) || !loggedIn || prepared.generation != generation {
		return tci.Receipt{}, tci.ErrPurchaseConfirmationRequired
	}
	if !quote.ExpiresAt.After(c.now()) {
		return tci.Receipt{}, tci.ErrPurchaseConfirmationRequired
	}
	if !prepared.contract.actionable || prepared.contract.action == nil || prepared.contract.method != http.MethodPost {
		return tci.Receipt{}, fmt.Errorf("%w: prepared form can no longer be submitted safely", tci.ErrUnsupported)
	}

	response, err := c.postPurchaseForm(ctx, prepared.contract.action, prepared.contract.source, cloneValues(prepared.contract.fields))
	if err != nil {
		return tci.Receipt{}, errors.Join(tci.ErrPurchaseAmbiguous, err)
	}
	if !isSuccessStatus(response.StatusCode) {
		return tci.Receipt{}, fmt.Errorf("%w: purchase returned HTTP %d", tci.ErrPurchaseAmbiguous, response.StatusCode)
	}
	doc, err := parseHTML(response.Body)
	if err != nil {
		return tci.Receipt{}, errors.Join(tci.ErrPurchaseAmbiguous, err)
	}
	if _, isLogin := loginForm(doc); isLogin {
		c.expireSession()
		return tci.Receipt{}, errors.Join(tci.ErrPurchaseAmbiguous, tci.ErrSessionExpired)
	}
	status, orderID, accepted := acceptedPurchase(doc)
	if !accepted {
		return tci.Receipt{}, fmt.Errorf("%w: response did not unambiguously accept the order", tci.ErrPurchaseAmbiguous)
	}
	return tci.Receipt{
		Site:      tci.SiteInternet,
		OrderID:   orderID,
		Status:    status,
		CreatedAt: c.now(),
	}, nil
}

func (c *Client) postPurchaseForm(ctx context.Context, target, source *url.URL, fields url.Values) (page, error) {
	c.httpMu.RLock()
	defer c.httpMu.RUnlock()
	client := *c.http
	strictPolicy := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		// Go follows 307/308 by replaying the original POST. A purchase must
		// never be replayed automatically; 301/302/303 become safe GETs and
		// still pass through the normal same-origin policy below.
		if err := validatePurchaseRedirectRequest(req, via); err != nil {
			return err
		}
		if strictPolicy == nil {
			return fmt.Errorf("%w: purchase redirect policy is unavailable", tci.ErrProtocolChanged)
		}
		if err := strictPolicy(req, via); err != nil {
			return err
		}
		// The caller's CheckRedirect hook runs inside strictPolicy and can mutate
		// the request. Recheck the final method and body so a redirected GET
		// cannot be changed back into a second purchase POST.
		return validatePurchaseRedirectRequest(req, via)
	}
	return c.postFormWithClient(ctx, &client, target, fields, source)
}

func validatePurchaseRedirectRequest(req *http.Request, via []*http.Request) error {
	if len(via) == 0 {
		return nil
	}
	if req == nil {
		return fmt.Errorf("%w: purchase redirect request is missing", tci.ErrProtocolChanged)
	}
	switch req.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
	default:
		return fmt.Errorf("%w: purchase redirect would replay a non-idempotent request", tci.ErrProtocolChanged)
	}
	if req.Body != nil && req.Body != http.NoBody {
		return fmt.Errorf("%w: purchase redirect attached an unexpected request body", tci.ErrProtocolChanged)
	}
	return nil
}

func (c *Client) discoverAddons(ctx context.Context) ([]discoveredOffer, error) {
	p, doc, err := c.authenticatedGET(ctx, c.base)
	if err != nil {
		return nil, err
	}
	offers, err := c.parseOfferForms(doc, p.URL)
	if err != nil {
		return nil, err
	}
	if len(offers) > maxDiscoveredOffers {
		return nil, fmt.Errorf("%w: too many add-on offers", tci.ErrProtocolChanged)
	}
	links, err := c.readOnlyLinks(doc, p.URL, linkLooksLikeAddons)
	if err != nil {
		return nil, err
	}
	for index, target := range links {
		if index >= 6 {
			break
		}
		linkedPage, linkedDoc, fetchErr := c.authenticatedGET(ctx, target)
		if fetchErr != nil {
			return nil, fetchErr
		}
		found, parseErr := c.parseOfferForms(linkedDoc, linkedPage.URL)
		if parseErr != nil {
			return nil, parseErr
		}
		offers = append(offers, found...)
		if len(offers) > maxDiscoveredOffers {
			return nil, fmt.Errorf("%w: too many add-on offers", tci.ErrProtocolChanged)
		}
	}
	return deduplicateOffers(offers)
}

func (c *Client) parseOfferForms(doc *html.Node, pageURL *url.URL) ([]discoveredOffer, error) {
	if documentHasUnsafePurchaseSemantics(doc) {
		return nil, fmt.Errorf("%w: document uses unsupported form association or base URL semantics", tci.ErrProtocolChanged)
	}
	pageText := visibleText(doc)
	pageIsAddon := looksLikeAddon(pageText)
	forms := collect(doc, func(n *html.Node) bool { return element(n, "form") })
	var offers []discoveredOffer
	for _, form := range forms {
		if formHasCredentialControls(form) {
			continue
		}
		formText := visibleText(form)
		actionRef, _ := attr(form, "action")
		formSignal := formText + " " + actionRef
		volume, _, _, hasVolume := firstVolume(formText)
		if !looksLikeAddon(formSignal) && !(pageIsAddon && hasVolume && looksLikePurchase(formSignal)) {
			continue
		}
		// The quote model can safely expose only one independently selectable
		// dimension. A second select/radio group would remain in the submitted
		// defaults while its volume or price may be absent from the chosen
		// option's quote, so fail closed for the entire form.
		if hasMultipleActiveChoiceGroups(form) {
			continue
		}

		contract, err := c.observePurchaseForm(form, pageURL)
		if err != nil {
			return nil, err
		}
		selectOffers, err := offersFromSelectOptions(form, contract, formText)
		if err != nil {
			return nil, err
		}
		if len(selectOffers) > 0 {
			offers = append(offers, selectOffers...)
			continue
		}
		choiceOffers, ambiguousChoices := offersFromRadioOptions(form, contract, formText)
		if ambiguousChoices {
			contract.actionable = false
			contract.reason = "purchase form has multiple independent volume choices"
		}
		if len(choiceOffers) > 0 {
			offers = append(offers, choiceOffers...)
			continue
		}

		addon, exactPrice := addonFromText(formText)
		if !exactPrice {
			continue
		}
		if addon.Volume == "" {
			addon.Volume = volume
		}
		addon.ID = observedOfferID(form, contract, addon, "")
		if addon.ID == "" {
			continue
		}
		if addon.Name == "" {
			addon.Name = addon.Volume
		}
		offers = append(offers, discoveredOffer{addon: addon, contract: contract})
	}
	return offers, nil
}

func (c *Client) observePurchaseForm(form *html.Node, pageURL *url.URL) (observedPurchaseForm, error) {
	contract := observedPurchaseForm{source: pageURL, fields: make(url.Values), actionable: true}
	document := form
	for document.Parent != nil {
		document = document.Parent
	}
	if documentHasUnsafePurchaseSemantics(document) {
		contract.actionable = false
		contract.reason = "document uses unsupported form association or base URL semantics"
	} else if reason := unsupportedPurchaseFormReason(form); reason != "" {
		contract.actionable = false
		contract.reason = reason
	}
	method, _ := attr(form, "method")
	if method == "" {
		method = http.MethodGet
	}
	contract.method = strings.ToUpper(strings.TrimSpace(method))
	actionRef, _ := attr(form, "action")
	if strings.TrimSpace(actionRef) == "" {
		contract.action = pageURL
	} else {
		action, err := c.resolveObserved(pageURL, actionRef)
		if err != nil {
			return observedPurchaseForm{}, err
		}
		contract.action = action
	}
	if contract.method != http.MethodPost {
		contract.actionable = false
		contract.reason = "purchase form does not use POST"
	}
	radioChecked := make(map[string]bool)
	radioRequired := make(map[string]bool)
	for _, input := range collect(form, func(n *html.Node) bool { return element(n, "input") }) {
		name, ok := attr(input, "name")
		if !ok || name == "" || hasAttr(input, "disabled") {
			continue
		}
		typeName, _ := attr(input, "type")
		typeName = strings.ToLower(typeName)
		value, _ := attr(input, "value")
		switch typeName {
		case "hidden":
			contract.fields.Add(name, value)
		case "checkbox":
			checked := hasAttr(input, "checked")
			if hasAttr(input, "required") && !checked {
				contract.actionable = false
				contract.reason = "purchase form has an unsatisfied required checkbox"
			}
			if checked {
				if !hasAttr(input, "value") {
					value = "on"
				}
				contract.fields.Add(name, value)
			}
		case "radio":
			if hasAttr(input, "required") {
				radioRequired[name] = true
			}
			if hasAttr(input, "checked") {
				if radioChecked[name] {
					contract.actionable = false
					contract.reason = "purchase form has multiple checked radio controls"
				}
				radioChecked[name] = true
				if !hasAttr(input, "value") {
					value = "on"
				}
				contract.fields.Add(name, value)
			}
		case "submit", "button", "reset":
			// Submit controls are selected below; the remaining types cannot
			// be reproduced safely from a read-only preparation.
		case "image", "file", "password":
			contract.actionable = false
			contract.reason = "purchase form uses an unsupported upload control"
		case "":
			contract.actionable = false
			contract.reason = "purchase form requires unobserved user input"
		default:
			if hasAttr(input, "readonly") && value != "" {
				contract.fields.Add(name, value)
			} else {
				contract.actionable = false
				contract.reason = "purchase form requires unobserved user input"
			}
		}
	}
	for name := range radioRequired {
		if !radioChecked[name] {
			contract.actionable = false
			contract.reason = "purchase form has an unsatisfied required radio group"
		}
	}

	for _, selectNode := range collect(form, func(n *html.Node) bool { return element(n, "select") }) {
		name, ok := attr(selectNode, "name")
		if !ok || name == "" || hasAttr(selectNode, "disabled") {
			continue
		}
		if hasAttr(selectNode, "multiple") || contract.fields.Has(name) {
			contract.actionable = false
			contract.reason = "purchase form has ambiguous repeated controls"
			continue
		}
		options := collect(selectNode, func(n *html.Node) bool { return element(n, "option") && !hasAttr(n, "disabled") })
		selected := ""
		hasSelection := false
		for index, option := range options {
			if index == 0 || hasAttr(option, "selected") {
				hasSelection = true
				selected, _ = attr(option, "value")
				if !hasAttr(option, "value") {
					selected = visibleText(option)
				}
			}
			if hasAttr(option, "selected") {
				break
			}
		}
		if hasSelection {
			contract.fields.Set(name, selected)
		}
		if hasAttr(selectNode, "required") && (!hasSelection || selected == "") {
			contract.actionable = false
			contract.reason = "purchase form has an unsatisfied required select"
		}
	}
	for _, textarea := range collect(form, func(n *html.Node) bool { return element(n, "textarea") }) {
		if name, ok := attr(textarea, "name"); ok && name != "" && !hasAttr(textarea, "disabled") {
			contract.actionable = false
			contract.reason = "purchase form requires unobserved user input"
		}
	}

	submitters, ambiguous := observedSubmitters(form)
	if ambiguous {
		contract.actionable = false
		contract.reason = "purchase form has ambiguous submit controls"
	}
	if len(submitters) == 1 {
		if submitters[0].name != "" {
			contract.fields.Add(submitters[0].name, submitters[0].value)
		}
	}
	return contract, nil
}

func documentHasUnsafePurchaseSemantics(doc *html.Node) bool {
	for _, base := range collect(doc, func(n *html.Node) bool { return element(n, "base") }) {
		if !insideInertHTML(base) {
			return true
		}
	}
	for _, tag := range []string{"button", "fieldset", "input", "object", "output", "select", "textarea"} {
		for _, control := range collect(doc, func(n *html.Node) bool { return element(n, tag) }) {
			if !insideInertHTML(control) && hasAttr(control, "form") {
				return true
			}
		}
	}
	return false
}

func unsupportedPurchaseFormReason(form *html.Node) string {
	if charset, present := attr(form, "accept-charset"); present && !legacyOnlyUTF8Charset(charset) {
		return "purchase form character encoding is unsupported"
	}
	if enctype, present := attr(form, "enctype"); present &&
		!strings.EqualFold(strings.TrimSpace(enctype), "application/x-www-form-urlencoded") {
		return "purchase form encoding is unsupported"
	}
	if hasAttr(form, "target") || hasAttr(form, "novalidate") {
		return "purchase form changes browser submission semantics"
	}
	if len(collect(form, func(n *html.Node) bool { return element(n, "form") })) != 1 {
		return "purchase form nesting is unsupported"
	}
	for _, tag := range []string{"object", "keygen"} {
		for _, control := range collect(form, func(n *html.Node) bool { return element(n, tag) }) {
			if !insideInertHTML(control) && !hasAttr(control, "disabled") {
				return "purchase form contains an unsupported control"
			}
		}
	}
	for _, fieldset := range collect(form, func(n *html.Node) bool { return element(n, "fieldset") }) {
		if !insideInertHTML(fieldset) && hasAttr(fieldset, "disabled") {
			return "purchase form contains a disabled fieldset"
		}
	}
	for _, optgroup := range collect(form, func(n *html.Node) bool { return element(n, "optgroup") }) {
		if !insideInertHTML(optgroup) && hasAttr(optgroup, "disabled") {
			return "purchase form contains a disabled option group"
		}
	}
	for _, selectNode := range collect(form, func(n *html.Node) bool { return element(n, "select") }) {
		if insideInertHTML(selectNode) || hasAttr(selectNode, "disabled") {
			continue
		}
		name, _ := attr(selectNode, "name")
		if hasAttr(selectNode, "required") && strings.TrimSpace(name) == "" {
			return "purchase form contains an unnamed required control"
		}
		if hasAttr(selectNode, "multiple") {
			return "purchase form contains a multiple select"
		}
		selected := 0
		for _, option := range collect(selectNode, func(n *html.Node) bool { return element(n, "option") }) {
			if !hasAttr(option, "value") {
				return "purchase form contains an implicit option value"
			}
			if hasAttr(option, "selected") {
				selected++
				if hasAttr(option, "disabled") {
					return "purchase form selects a disabled option"
				}
			}
		}
		if selected > 1 {
			return "purchase form contains multiple selected options"
		}
	}
	for _, input := range collect(form, func(n *html.Node) bool { return element(n, "input") }) {
		if insideInertHTML(input) || hasAttr(input, "disabled") {
			continue
		}
		if hasAttr(input, "dirname") {
			return "purchase form contains a directionality control"
		}
		name, _ := attr(input, "name")
		if hasAttr(input, "required") && strings.TrimSpace(name) == "" {
			return "purchase form contains an unnamed required control"
		}
	}
	for _, textarea := range collect(form, func(n *html.Node) bool { return element(n, "textarea") }) {
		if insideInertHTML(textarea) || hasAttr(textarea, "disabled") {
			continue
		}
		if hasAttr(textarea, "dirname") || hasAttr(textarea, "name") || hasAttr(textarea, "required") {
			return "purchase form contains an unsupported textarea"
		}
	}
	for _, tag := range []string{"input", "button"} {
		for _, control := range collect(form, func(n *html.Node) bool { return element(n, tag) }) {
			if insideInertHTML(control) || hasAttr(control, "disabled") || !legacySubmitControl(control) {
				continue
			}
			for _, override := range []string{"formaction", "formenctype", "formmethod", "formnovalidate", "formtarget"} {
				if hasAttr(control, override) {
					return "purchase submit control overrides form semantics"
				}
			}
		}
	}
	return ""
}

func legacySubmitControl(control *html.Node) bool {
	typeName, present := attr(control, "type")
	typeName = strings.ToLower(strings.TrimSpace(typeName))
	switch {
	case element(control, "button"):
		return !present || typeName == "" || typeName == "submit"
	case element(control, "input"):
		return typeName == "submit" || typeName == "image"
	default:
		return false
	}
}

type submitter struct {
	name   string
	value  string
	signal string
	node   *html.Node
}

func hasMultipleActiveChoiceGroups(form *html.Node) bool {
	groups := 0
	for _, selectNode := range collect(form, func(n *html.Node) bool { return element(n, "select") }) {
		if insideInertHTML(selectNode) || hasAttr(selectNode, "disabled") {
			continue
		}
		name, _ := attr(selectNode, "name")
		if strings.TrimSpace(name) == "" {
			continue
		}
		hasOption := false
		for _, option := range collect(selectNode, func(n *html.Node) bool { return element(n, "option") }) {
			if insideInertHTML(option) || hasAttr(option, "disabled") {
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
	for _, input := range collect(form, func(n *html.Node) bool { return element(n, "input") }) {
		if insideInertHTML(input) || hasAttr(input, "disabled") {
			continue
		}
		typeName, _ := attr(input, "type")
		if !strings.EqualFold(strings.TrimSpace(typeName), "radio") {
			continue
		}
		name, _ := attr(input, "name")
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

func observedSubmitters(form *html.Node) ([]submitter, bool) {
	var all []submitter
	for _, n := range collect(form, func(n *html.Node) bool {
		if element(n, "button") {
			typeName, _ := attr(n, "type")
			return typeName == "" || strings.EqualFold(typeName, "submit")
		}
		if element(n, "input") {
			typeName, _ := attr(n, "type")
			return strings.EqualFold(typeName, "submit")
		}
		return false
	}) {
		if insideInertHTML(n) || effectivelyHidden(n) || hasAttr(n, "disabled") {
			continue
		}
		name, _ := attr(n, "name")
		value, hasValue := attr(n, "value")
		if element(n, "input") && name != "" && !hasValue {
			// The browser-supplied default value of <input type=submit> is
			// user-agent dependent, so it is not an observed form value.
			return nil, true
		}
		all = append(all, submitter{name: name, value: value, signal: value + " " + visibleText(n), node: n})
	}
	if len(all) <= 1 {
		return all, false
	}
	var purchase []submitter
	for _, candidate := range all {
		if looksLikePurchase(candidate.signal) {
			purchase = append(purchase, candidate)
		}
	}
	if len(purchase) == 1 {
		return purchase, false
	}
	return nil, true
}

func offersFromSelectOptions(form *html.Node, base observedPurchaseForm, formText string) ([]discoveredOffer, error) {
	var offers []discoveredOffer
	for _, selectNode := range collect(form, func(n *html.Node) bool { return element(n, "select") }) {
		if hasAttr(selectNode, "disabled") {
			continue
		}
		name, ok := attr(selectNode, "name")
		if !ok || name == "" {
			continue
		}
		for _, option := range collect(selectNode, func(n *html.Node) bool { return element(n, "option") && !hasAttr(n, "disabled") }) {
			optionText := visibleText(option)
			_, _, _, hasVolume := firstVolume(optionText)
			if !hasVolume {
				continue
			}
			value, hasValue := attr(option, "value")
			if !hasValue || value == "" {
				continue
			}
			contract := cloneContract(base)
			contract.fields.Set(name, value)
			addon, exactPrice := addonFromText(optionText)
			if !exactPrice {
				continue
			}
			addon.Description = truncateText(normalizeSpace(formText+" "+optionText), 512)
			addon.ID = observedOfferID(form, contract, addon, value)
			if addon.ID == "" {
				continue
			}
			if addon.Name == "" {
				addon.Name = optionText
			}
			offers = append(offers, discoveredOffer{addon: addon, contract: contract})
		}
	}
	return offers, nil
}

func offersFromRadioOptions(form *html.Node, base observedPurchaseForm, formText string) ([]discoveredOffer, bool) {
	groups := make(map[string][]*html.Node)
	for _, input := range collect(form, func(n *html.Node) bool {
		if !element(n, "input") || hasAttr(n, "disabled") {
			return false
		}
		typeName, _ := attr(n, "type")
		return strings.EqualFold(typeName, "radio")
	}) {
		name, nameOK := attr(input, "name")
		value, valueOK := attr(input, "value")
		if nameOK && valueOK && name != "" && value != "" {
			groups[name] = append(groups[name], input)
		}
	}

	var result []discoveredOffer
	for name, inputs := range groups {
		var group []discoveredOffer
		for _, input := range inputs {
			optionText := labelForControl(form, input)
			_, _, _, hasVolume := firstVolume(optionText)
			if !hasVolume {
				continue
			}
			value, _ := attr(input, "value")
			contract := cloneContract(base)
			contract.fields.Del(name)
			contract.fields.Add(name, value)
			addon, exactPrice := addonFromText(optionText)
			if !exactPrice {
				continue
			}
			addon.Description = truncateText(normalizeSpace(formText+" "+optionText), 512)
			addon.ID = observedOfferID(form, contract, addon, value)
			if addon.ID == "" {
				continue
			}
			group = append(group, discoveredOffer{addon: addon, contract: contract})
		}
		if len(group) > 0 {
			// More than one independent radio group containing volume choices
			// would require a Cartesian product and portal-specific semantics.
			// Do not derive such combinations without observed documentation.
			if len(result) > 0 {
				return nil, true
			}
			result = group
		}
	}
	return result, false
}

func labelForControl(form, control *html.Node) string {
	if id, ok := attr(control, "id"); ok && id != "" {
		for _, label := range collect(form, func(n *html.Node) bool { return element(n, "label") }) {
			if target, found := attr(label, "for"); found && target == id {
				return visibleText(label)
			}
		}
	}
	for ancestor, depth := control.Parent, 0; ancestor != nil && ancestor != form && depth < 3; ancestor, depth = ancestor.Parent, depth+1 {
		text := visibleText(ancestor)
		if _, _, _, ok := firstVolume(text); ok {
			return text
		}
	}
	return ""
}

func addonFromText(text string) (tci.Addon, bool) {
	text = normalizeSpace(text)
	volume, _, _, _ := firstVolume(text)
	amount, currency, exactPrice := uniqueAmount(text)
	if !exactPrice {
		return tci.Addon{}, false
	}
	name := truncateText(text, 160)
	return tci.Addon{
		Name:        name,
		Volume:      volume,
		Amount:      amount,
		Currency:    currency,
		Description: truncateText(text, 512),
	}, true
}

func firstVolume(text string) (display, number, unit string, ok bool) {
	match := usageQuantityRE.FindStringSubmatch(normalizeSpace(text))
	if match == nil {
		return "", "", "", false
	}
	return normalizeSpace(match[1] + " " + match[2]), match[1], match[2], true
}

func uniqueAmount(text string) (amount, currency string, ok bool) {
	type pair struct {
		amount   string
		currency string
	}
	pairs := make(map[string]pair)
	for _, match := range amountRE.FindAllStringSubmatch(normalizeSpace(text), -1) {
		canonicalAmount, err := normalizeNumber(match[1])
		if err != nil {
			return "", "", false
		}
		canonicalCurrency, valid := canonicalCurrency(match[2])
		if !valid {
			return "", "", false
		}
		key := canonicalAmount + "\x00" + canonicalCurrency
		if _, exists := pairs[key]; !exists {
			pairs[key] = pair{amount: normalizeSpace(match[1]), currency: normalizeSpace(match[2])}
		}
	}
	if len(pairs) != 1 {
		return "", "", false
	}
	for _, observed := range pairs {
		return observed.amount, observed.currency, true
	}
	return "", "", false
}

func canonicalCurrency(value string) (string, bool) {
	switch strings.ToLower(normalizeSpace(value)) {
	case "ریال", "ريال", "irr", "rial":
		return "IRR", true
	case "تومان", "toman":
		return "IRT", true
	default:
		return "", false
	}
}

func observedOfferID(form *html.Node, contract observedPurchaseForm, _ tci.Addon, optionValue string) string {
	candidates := make(map[string]struct{})
	addCandidate := func(value string) {
		value = strings.TrimSpace(value)
		if validObservedOfferID(value) {
			candidates[value] = struct{}{}
		}
	}
	if optionValue != "" {
		addCandidate(optionValue)
	}
	priority := []string{"offer_id", "addon_id", "package_id", "product_id", "service_id", "plan_id", "tariff_id"}
	for _, wanted := range priority {
		for name, values := range contract.fields {
			key := strings.ToLower(strings.ReplaceAll(name, "-", "_"))
			if key == wanted && len(values) == 1 && strings.TrimSpace(values[0]) != "" {
				addCandidate(values[0])
			}
		}
	}
	for _, key := range []string{"data-offer-id", "data-addon-id", "data-package-id", "data-product-id", "data-service-id", "data-plan-id", "data-tariff-id"} {
		if value, ok := attr(form, key); ok && strings.TrimSpace(value) != "" {
			addCandidate(value)
		}
	}
	if len(candidates) != 1 {
		return ""
	}
	for candidate := range candidates {
		return candidate
	}
	return ""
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

func formHasCredentialControls(form *html.Node) bool {
	for _, name := range []string{"username", "password", "captcha"} {
		if _, ok := descendantVisibleInput(form, name); ok {
			return true
		}
	}
	return false
}

func looksLikeAddon(value string) bool {
	lower := strings.ToLower(normalizeSpace(value))
	return containsAny(lower,
		"حجم اضافه", "ترافیک اضافه", "بسته افزایشی", "بسته اضافه", "خرید حجم", "افزایش حجم",
		"خرید ترافیک", "افزایش ترافیک", "بسته ترافیک", "خرید بسته",
		"addon", "add-on", "extra volume", "extra traffic", "traffic package",
	)
}

func looksLikePurchase(value string) bool {
	lower := strings.ToLower(normalizeSpace(value))
	return containsAny(lower, "خرید", "سفارش", "تهیه", "انتخاب", "ادامه", "buy", "purchase", "order", "select", "continue")
}

func linkLooksLikeAddons(text, href string) bool {
	combined := strings.ToLower(normalizeSpace(text + " " + href))
	if containsAny(combined, "logout", "signout", "خروج", "confirm", "submit", "checkout", "payment", "پرداخت", "تایید", "تأیید", "ثبت سفارش") {
		return false
	}
	return looksLikeAddon(combined) || containsAny(combined, "addons", "packages", "shop")
}

func deduplicateOffers(input []discoveredOffer) ([]discoveredOffer, error) {
	byID := make(map[string]discoveredOffer)
	for _, offer := range input {
		if strings.TrimSpace(offer.addon.ID) == "" || len(offer.addon.ID) > 256 ||
			strings.TrimSpace(offer.addon.Volume) == "" || len(offer.addon.Volume) > 256 ||
			len(offer.addon.Amount) > 256 || len(offer.addon.Currency) > 64 {
			return nil, fmt.Errorf("%w: observed offer fields are invalid", tci.ErrProtocolChanged)
		}
		if existing, ok := byID[offer.addon.ID]; ok {
			if existing.addon != offer.addon || contractFingerprint(existing.contract) != contractFingerprint(offer.contract) {
				return nil, fmt.Errorf("%w: conflicting forms use offer ID %q", tci.ErrProtocolChanged, offer.addon.ID)
			}
			continue
		}
		byID[offer.addon.ID] = offer
	}
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	result := make([]discoveredOffer, 0, len(ids))
	for _, id := range ids {
		result = append(result, byID[id])
	}
	return result, nil
}

func (c *Client) confirmationDigest(quote tci.Quote, contract observedPurchaseForm, generation uint64) string {
	mac := hmac.New(sha256.New, c.quoteKey[:])
	fmt.Fprintf(mac, "%s\n%s\n%s\n%s\n%s\n%s\n%s\n%d\n%d\n%d\n%s",
		quote.Site, quote.Offer.ID, quote.Offer.Name, quote.Offer.Volume,
		quote.Offer.Amount, quote.Offer.Currency, quote.Offer.Description,
		quote.PreparedAt.UnixNano(), quote.ExpiresAt.UnixNano(), generation, contractFingerprint(contract))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func contractFingerprint(contract observedPurchaseForm) string {
	action := ""
	if contract.action != nil {
		action = contract.action.String()
	}
	source := ""
	if contract.source != nil {
		source = contract.source.String()
	}
	return contract.method + "\n" + action + "\n" + source + "\n" + contract.fields.Encode()
}

func cloneContract(contract observedPurchaseForm) observedPurchaseForm {
	result := contract
	result.fields = cloneValues(contract.fields)
	if contract.action != nil {
		actionCopy := *contract.action
		result.action = &actionCopy
	}
	if contract.source != nil {
		sourceCopy := *contract.source
		result.source = &sourceCopy
	}
	return result
}

func cloneValues(values url.Values) url.Values {
	result := make(url.Values, len(values))
	for key, entries := range values {
		result[key] = append([]string(nil), entries...)
	}
	return result
}

func sameQuote(a, b tci.Quote) bool {
	return a.Site == b.Site && a.Offer == b.Offer &&
		a.ConfirmationDigest == b.ConfirmationDigest &&
		a.PreparedAt.Equal(b.PreparedAt) && a.ExpiresAt.Equal(b.ExpiresAt)
}

func acceptedPurchase(doc *html.Node) (status, orderID string, accepted bool) {
	text := normalizeSpace(visibleText(doc))
	lower := strings.ToLower(text)
	negative := hasPurchaseRejectionText(lower)
	positive := hasPurchaseAcceptanceText(lower)
	if negative || !positive {
		return "", "", false
	}
	identifier, tied := purchaseEvidenceOrderID(doc)
	if !tied {
		return "", "", false
	}
	orderID = identifier
	status = "accepted"
	if containsAny(lower, "pending", "در انتظار") {
		status = "pending"
	}
	return status, orderID, true
}

func hasPurchaseRejectionText(text string) bool {
	return containsAny(text,
		"خرید ناموفق", "سفارش ناموفق", "پرداخت ناموفق", "انجام نشد", "رد شد", "لغو شد",
		"purchase failed", "order failed", "payment failed", "not successful", "declined", "rejected", "cancelled", "canceled")
}

func hasPurchaseAcceptanceText(text string) bool {
	return containsAny(text,
		"خرید با موفقیت", "سفارش با موفقیت", "سفارش شما با موفقیت", "سفارش ثبت شد", "پرداخت با موفقیت",
		"purchase successful", "purchase completed", "order accepted", "order confirmed", "order was successful", "payment successful")
}

type purchaseOrderIDEvidence struct {
	id        string
	container *html.Node
}

const maximumPurchaseOrderIDEvidence = 64

// purchaseEvidenceOrderID requires one consistent visible identifier and ties
// it to the rendered element that carries explicit purchase-success text. A
// stale identifier elsewhere on a redirected dashboard is not receipt proof.
func purchaseEvidenceOrderID(doc *html.Node) (string, bool) {
	evidence, valid := visiblePurchaseOrderIDEvidence(doc)
	if !valid || len(evidence) == 0 {
		return "", false
	}
	identifiers := make(map[string]struct{}, len(evidence))
	for _, item := range evidence {
		identifiers[item.id] = struct{}{}
	}
	if len(identifiers) != 1 {
		return "", false
	}
	for identifier := range identifiers {
		for _, item := range evidence {
			if item.id != identifier || item.container == nil {
				continue
			}
			containerText := strings.ToLower(visibleText(item.container))
			if hasPurchaseAcceptanceText(containerText) && !hasPurchaseRejectionText(containerText) {
				return identifier, true
			}
		}
	}
	return "", false
}

func visiblePurchaseOrderIDEvidence(doc *html.Node) ([]purchaseOrderIDEvidence, bool) {
	evidence := make([]purchaseOrderIDEvidence, 0, 1)
	valid := true
	for _, node := range collect(doc, func(node *html.Node) bool {
		return node.Type == html.ElementNode || node.Type == html.TextNode
	}) {
		if effectivelyHidden(node) {
			continue
		}
		if isHiddenInput(node) {
			continue
		}
		if node.Type == html.TextNode {
			for _, match := range orderIDRE.FindAllStringSubmatch(normalizeSpace(node.Data), -1) {
				if len(evidence) >= maximumPurchaseOrderIDEvidence || len(match) < 2 {
					valid = false
					continue
				}
				identifier, ok := normalizedIdentifier(match[1])
				if !ok {
					valid = false
					continue
				}
				evidence = append(evidence, purchaseOrderIDEvidence{id: identifier, container: node.Parent})
			}
			continue
		}
		for _, key := range []string{"data-order-id", "data-order-number", "data-tracking-code", "data-reference-id"} {
			value, present := attr(node, key)
			if !present {
				continue
			}
			if len(evidence) >= maximumPurchaseOrderIDEvidence {
				valid = false
				continue
			}
			identifier, ok := normalizedIdentifier(value)
			if !ok {
				valid = false
				continue
			}
			evidence = append(evidence, purchaseOrderIDEvidence{id: identifier, container: node})
		}
	}
	return evidence, valid
}

func normalizedIdentifier(value string) (string, bool) {
	var b strings.Builder
	for _, r := range strings.TrimSpace(value) {
		switch {
		case r >= '۰' && r <= '۹':
			b.WriteRune('0' + r - '۰')
		case r >= '٠' && r <= '٩':
			b.WriteRune('0' + r - '٠')
		case r >= '0' && r <= '9', r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r == '-', r == '_':
			b.WriteRune(r)
		default:
			return "", false
		}
	}
	normalized := b.String()
	return normalized, validOrderIDRE.MatchString(normalized)
}

func truncateText(value string, maxRunes int) string {
	runes := []rune(normalizeSpace(value))
	if len(runes) <= maxRunes {
		return string(runes)
	}
	return string(runes[:maxRunes])
}
