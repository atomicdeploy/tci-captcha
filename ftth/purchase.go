package ftth

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strings"
	"time"

	tci "github.com/atomicdeploy/tci-captcha"
	"golang.org/x/net/html"
)

type pendingPurchase struct {
	quote      tci.Quote
	contract   purchaseContract
	generation uint64
}

const maximumPendingPurchases = 32

var (
	orderIDPattern      = regexp.MustCompile(`(?i)(?:(?:order|reference|tracking)\s*(?:id|number|no\.?|code|#)|کد\s*(?:پیگیری|سفارش)|شماره\s*(?:پیگیری|سفارش))\s*[:#-]?\s*([[:alnum:]_-]{3,64})`)
	validOrderIDPattern = regexp.MustCompile(`^[[:alnum:]_-]{3,128}$`)
)

// PreparePurchase creates a side-effect-free, short-lived quote for an offer
// discovered from an explicit POST form. It never submits that form.
func (client *Client) PreparePurchase(ctx context.Context, offerID string) (tci.Quote, error) {
	if ctx == nil {
		return tci.Quote{}, errors.New("ftth: context must not be nil")
	}
	if err := ctx.Err(); err != nil {
		return tci.Quote{}, err
	}
	if err := client.beginOperation(ctx); err != nil {
		return tci.Quote{}, err
	}
	defer client.endOperation()
	if err := ctx.Err(); err != nil {
		return tci.Quote{}, err
	}
	offerID = strings.TrimSpace(offerID)
	if offerID == "" {
		return tci.Quote{}, fmt.Errorf("%w: offer ID is required", tci.ErrUnsupported)
	}

	snapshot := client.snapshot()
	if !snapshot.authenticated {
		return tci.Quote{}, tci.ErrSessionExpired
	}
	contract, exists := snapshot.offers[offerID]
	if !exists {
		if _, err := client.listAddons(ctx); err != nil {
			return tci.Quote{}, err
		}
		snapshot = client.snapshot()
		contract, exists = snapshot.offers[offerID]
	}
	if !exists || contract.action == nil || !sameOrigin(client.baseURL, contract.action) ||
		!validObservedOfferID(contract.offer.ID) || contract.offer.Volume == "" ||
		contract.offer.Amount == "" || contract.offer.Currency == "" {
		return tci.Quote{}, fmt.Errorf("%w: offer has no observed purchase contract", tci.ErrUnsupported)
	}

	preparedAt := client.now()
	quote := tci.Quote{
		Site:       tci.SiteFTTH,
		Offer:      contract.offer,
		PreparedAt: preparedAt,
		ExpiresAt:  preparedAt.Add(client.quoteTTL),
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return tci.Quote{}, fmt.Errorf("ftth: prepare confirmation nonce: %w", err)
	}
	quote.ConfirmationDigest = client.quoteDigest(quote, contract, nonce)

	client.stateMu.Lock()
	defer client.stateMu.Unlock()
	if !client.state.authenticated || client.state.generation != snapshot.generation {
		return tci.Quote{}, tci.ErrSessionExpired
	}
	for digest, pending := range client.pending {
		if !pending.quote.ExpiresAt.After(preparedAt) {
			delete(client.pending, digest)
		}
	}
	if len(client.pending) >= maximumPendingPurchases {
		return tci.Quote{}, fmt.Errorf("%w: too many outstanding purchase confirmations", tci.ErrUnsupported)
	}
	client.pending[quote.ConfirmationDigest] = pendingPurchase{
		quote:      quote,
		contract:   contract.clone(),
		generation: snapshot.generation,
	}
	return quote, nil
}

func (client *Client) quoteDigest(quote tci.Quote, contract purchaseContract, nonce []byte) string {
	mac := hmac.New(sha256.New, client.quoteKey[:])
	fmt.Fprintf(mac, "v1\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%d\x00%d\x00",
		quote.Site,
		quote.Offer.ID,
		quote.Offer.Name,
		quote.Offer.Volume,
		quote.Offer.Amount,
		quote.Offer.Currency,
		quote.PreparedAt.UnixNano(),
		quote.ExpiresAt.UnixNano(),
	)
	mac.Write([]byte(contract.action.String()))
	mac.Write([]byte{0})
	mac.Write([]byte(canonicalValues(contract.fields)))
	mac.Write([]byte{0})
	mac.Write(nonce)
	return "v1-" + hex.EncodeToString(mac.Sum(nil))
}

// ConfirmPurchase submits a prepared order exactly once. confirmation must be
// the digest returned by PreparePurchase. Any response that does not prove a
// definite acceptance or rejection is reported as ErrPurchaseAmbiguous and is
// never retried automatically.
func (client *Client) ConfirmPurchase(ctx context.Context, quote tci.Quote, confirmation string) (tci.Receipt, error) {
	if ctx == nil {
		return tci.Receipt{}, errors.New("ftth: context must not be nil")
	}
	if err := ctx.Err(); err != nil {
		return tci.Receipt{}, err
	}
	if err := client.beginOperation(ctx); err != nil {
		return tci.Receipt{}, err
	}
	defer client.endOperation()
	client.purchaseMu.Lock()
	defer client.purchaseMu.Unlock()
	if err := ctx.Err(); err != nil {
		return tci.Receipt{}, err
	}
	if quote.Site != tci.SiteFTTH || quote.ConfirmationDigest == "" || !constantTimeEqual(confirmation, quote.ConfirmationDigest) {
		return tci.Receipt{}, tci.ErrPurchaseConfirmationRequired
	}

	client.stateMu.Lock()
	pending, exists := client.pending[quote.ConfirmationDigest]
	if !exists || !quotesEqual(pending.quote, quote) {
		client.stateMu.Unlock()
		return tci.Receipt{}, tci.ErrPurchaseConfirmationRequired
	}
	if !client.state.authenticated || client.state.generation != pending.generation {
		delete(client.pending, quote.ConfirmationDigest)
		client.stateMu.Unlock()
		return tci.Receipt{}, tci.ErrSessionExpired
	}
	if !quote.ExpiresAt.After(client.now()) {
		delete(client.pending, quote.ConfirmationDigest)
		client.stateMu.Unlock()
		return tci.Receipt{}, tci.ErrPurchaseConfirmationRequired
	}
	// Consume before I/O. A failed/ambiguous submission cannot be replayed by
	// calling ConfirmPurchase again with the same quote.
	delete(client.pending, quote.ConfirmationDigest)
	contract := pending.contract.clone()
	client.stateMu.Unlock()

	headers := make(http.Header)
	headers.Set("Content-Type", "application/x-www-form-urlencoded")
	headers.Set("Origin", originString(client.baseURL))
	if contract.sourceURL != nil {
		headers.Set("Referer", contract.sourceURL.String())
	}
	response, err := client.send(ctx, http.MethodPost, contract.action, strings.NewReader(contract.fields.Encode()), headers, client.htmlLimit)
	if err != nil {
		return tci.Receipt{}, errors.Join(tci.ErrPurchaseAmbiguous, err)
	}

	if response.status < http.StatusOK || response.status >= http.StatusMultipleChoices {
		statusErr := fmt.Errorf("order result used HTTP %d", response.status)
		switch response.status {
		case http.StatusUnauthorized, http.StatusForbidden:
			client.expireSession()
			return tci.Receipt{}, errors.Join(tci.ErrPurchaseAmbiguous, tci.ErrSessionExpired, statusErr)
		case http.StatusTooManyRequests:
			return tci.Receipt{}, errors.Join(tci.ErrPurchaseAmbiguous, tci.ErrRateLimited, statusErr)
		default:
			return tci.Receipt{}, errors.Join(tci.ErrPurchaseAmbiguous, statusErr)
		}
	}

	receipt, outcome := parsePurchaseOutcome(response.body, response.contentType, client.now())
	switch outcome {
	case purchaseAccepted:
		return receipt, nil
	case purchaseRejected:
		return tci.Receipt{}, fmt.Errorf("%w: portal explicitly rejected the order", tci.ErrProtocolChanged)
	case purchaseSessionExpired:
		client.expireSession()
		return tci.Receipt{}, errors.Join(tci.ErrPurchaseAmbiguous, tci.ErrSessionExpired)
	default:
		return tci.Receipt{}, tci.ErrPurchaseAmbiguous
	}
}

func constantTimeEqual(left, right string) bool {
	if len(left) != len(right) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}

func quotesEqual(left, right tci.Quote) bool {
	return left.Site == right.Site &&
		left.Offer == right.Offer &&
		left.ConfirmationDigest == right.ConfirmationDigest &&
		left.PreparedAt.Equal(right.PreparedAt) &&
		left.ExpiresAt.Equal(right.ExpiresAt)
}

type purchaseOutcome int

const (
	purchaseUnknown purchaseOutcome = iota
	purchaseAccepted
	purchaseRejected
	purchaseSessionExpired
)

func parsePurchaseOutcome(payload []byte, contentType string, observedAt time.Time) (tci.Receipt, purchaseOutcome) {
	mediaType, _, _ := mime.ParseMediaType(contentType)
	if mediaType == "application/json" || mediaType == "text/json" {
		return parseJSONPurchaseOutcome(payload, observedAt)
	}
	document, err := requireDocument(payload)
	if err != nil {
		return tci.Receipt{}, purchaseUnknown
	}
	if containsLoginForm(document) {
		return tci.Receipt{}, purchaseSessionExpired
	}
	text := strings.ToLower(nodeText(document))
	negative := hasPurchaseRejectionText(text)
	positive := hasPurchaseAcceptanceText(text)
	if negative && positive {
		return tci.Receipt{}, purchaseUnknown
	}
	if negative {
		return tci.Receipt{}, purchaseRejected
	}
	if !positive {
		return tci.Receipt{}, purchaseUnknown
	}
	orderID, tied := purchaseEvidenceOrderID(document)
	if !tied {
		return tci.Receipt{}, purchaseUnknown
	}
	status := "accepted"
	if containsAny(text, "pending", "در انتظار") {
		status = "pending"
	}
	return tci.Receipt{Site: tci.SiteFTTH, OrderID: orderID, Status: status, CreatedAt: observedAt}, purchaseAccepted
}

func hasPurchaseRejectionText(text string) bool {
	return containsAny(text,
		"purchase failed", "order failed", "payment failed", "declined", "not accepted",
		"purchase unsuccessful", "order unsuccessful", "payment unsuccessful", "not successful",
		"خرید ناموفق", "خريد ناموفق", "سفارش ناموفق", "پرداخت ناموفق", "تراکنش ناموفق")
}

func hasPurchaseAcceptanceText(text string) bool {
	return containsAny(text,
		"purchase successful", "order confirmed", "order accepted", "payment successful", "successfully registered",
		"خرید موفق", "خريد موفق", "سفارش ثبت شد", "سفارش موفق", "پرداخت موفق", "با موفقیت ثبت شد", "با موفقيت ثبت شد")
}

type orderIDEvidence struct {
	id        string
	container *html.Node
}

const maximumOrderIDEvidence = 64

// purchaseEvidenceOrderID accepts only one consistent visible identifier and
// requires that identifier to occur in the same rendered element as explicit
// purchase-acceptance text. An unrelated order-history ID elsewhere on a
// redirected page is not receipt evidence.
func purchaseEvidenceOrderID(document *html.Node) (string, bool) {
	evidence, valid := visibleOrderIDEvidence(document)
	if !valid || len(evidence) == 0 {
		return "", false
	}
	unique := make(map[string]struct{})
	for _, item := range evidence {
		unique[item.id] = struct{}{}
	}
	if len(unique) != 1 {
		return "", false
	}
	var orderID string
	for value := range unique {
		orderID = value
	}
	for _, item := range evidence {
		if item.id != orderID || item.container == nil {
			continue
		}
		containerText := strings.ToLower(nodeText(item.container))
		if hasPurchaseAcceptanceText(containerText) && !hasPurchaseRejectionText(containerText) {
			return orderID, true
		}
	}
	return "", false
}

func visibleOrderIDEvidence(document *html.Node) ([]orderIDEvidence, bool) {
	var evidence []orderIDEvidence
	valid := true
	addEvidence := func(item orderIDEvidence) bool {
		if len(evidence) >= maximumOrderIDEvidence {
			valid = false
			return false
		}
		evidence = append(evidence, item)
		return true
	}
	walk(document, func(node *html.Node) bool {
		if hidesRenderedContent(node) {
			return false
		}
		if isHiddenInput(node) {
			return true
		}
		if node.Type == html.TextNode {
			for _, match := range orderIDPattern.FindAllStringSubmatch(normalizeDigits(node.Data), -1) {
				if len(match) < 2 || !validPurchaseOrderID(match[1]) {
					valid = false
					continue
				}
				if !addEvidence(orderIDEvidence{id: match[1], container: node.Parent}) {
					return false
				}
			}
			return true
		}
		if node.Type != html.ElementNode {
			return true
		}
		for _, attr := range node.Attr {
			key := normalizedIdentifier(attr.Key)
			if key == "dataorderid" || key == "dataordernumber" || key == "orderid" || key == "ordernumber" || key == "referenceid" {
				value := strings.TrimSpace(attr.Val)
				if !validPurchaseOrderID(value) {
					valid = false
					continue
				}
				if !addEvidence(orderIDEvidence{id: value, container: node}) {
					return false
				}
			}
		}
		return true
	})
	return evidence, valid
}

func validPurchaseOrderID(value string) bool {
	return strings.TrimSpace(value) == value && validOrderIDPattern.MatchString(value)
}

func parseJSONPurchaseOutcome(payload []byte, observedAt time.Time) (tci.Receipt, purchaseOutcome) {
	object, ok := decodeJSONObject(payload)
	if !ok {
		return tci.Receipt{}, purchaseUnknown
	}
	success, successKnown, successConsistent := consistentJSONBool(object, "success", "ok", "accepted")
	status, statusOutcome, statusKnown, statusConsistent := consistentJSONStatus(object, "status", "state")
	orderID, _, orderIDConsistent := consistentJSONOrderID(object,
		"orderId", "order_id", "orderNumber", "order_number", "referenceId", "reference_id")
	if !successConsistent || !statusConsistent || !orderIDConsistent {
		return tci.Receipt{}, purchaseUnknown
	}
	switch {
	case successKnown && success && statusKnown && statusOutcome == purchaseRejected:
		return tci.Receipt{}, purchaseUnknown
	case successKnown && !success && statusKnown && statusOutcome == purchaseAccepted:
		return tci.Receipt{}, purchaseUnknown
	case successKnown && !success:
		return tci.Receipt{}, purchaseRejected
	case !successKnown && statusKnown && statusOutcome == purchaseRejected:
		return tci.Receipt{}, purchaseRejected
	case !successKnown && (!statusKnown || statusOutcome != purchaseAccepted):
		// An order/reference ID alone can also identify a rejected transaction;
		// it is not proof that an order was accepted.
		return tci.Receipt{}, purchaseUnknown
	}
	if status == "" {
		status = "accepted"
	}
	if !validPurchaseOrderID(orderID) {
		return tci.Receipt{}, purchaseUnknown
	}
	return tci.Receipt{Site: tci.SiteFTTH, OrderID: orderID, Status: status, CreatedAt: observedAt}, purchaseAccepted
}

func exactJSONPurchaseStatus(status string) purchaseOutcome {
	normalized := strings.ToLower(status)
	normalized = strings.NewReplacer("_", " ", "-", " ").Replace(normalized)
	normalized = collapseSpace(normalized)
	switch normalized {
	case "accepted", "success", "successful", "created", "confirmed", "paid", "pending", "completed", "complete", "ok",
		"order accepted", "order created", "order confirmed", "purchase successful", "payment successful", "successfully registered",
		"موفق", "سفارش موفق", "سفارش ثبت شد", "پرداخت موفق", "در انتظار":
		return purchaseAccepted
	case "failed", "failure", "unsuccessful", "declined", "rejected", "cancelled", "canceled", "not accepted", "not successful", "error", "invalid",
		"order failed", "purchase failed", "payment failed", "order unsuccessful", "purchase unsuccessful", "payment unsuccessful",
		"ناموفق", "رد شد", "لغو شد", "خطا":
		return purchaseRejected
	default:
		return purchaseUnknown
	}
}

type jsonObject map[string][]any

func decodeJSONObject(payload []byte) (jsonObject, bool) {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return nil, false
	}
	object := make(jsonObject)
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return nil, false
		}
		key, ok := keyToken.(string)
		if !ok {
			return nil, false
		}
		var value any
		if err := decoder.Decode(&value); err != nil {
			return nil, false
		}
		normalizedKey := strings.ToLower(key)
		object[normalizedKey] = append(object[normalizedKey], value)
	}
	closing, err := decoder.Token()
	if err != nil || closing != json.Delim('}') {
		return nil, false
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, false
	}
	return object, true
}

func jsonAliasValues(object jsonObject, keys ...string) []any {
	var values []any
	for _, key := range keys {
		values = append(values, object[strings.ToLower(key)]...)
	}
	return values
}

func consistentJSONBool(object jsonObject, keys ...string) (value, present, consistent bool) {
	consistent = true
	for _, candidate := range jsonAliasValues(object, keys...) {
		boolean, ok := candidate.(bool)
		if !ok {
			return false, true, false
		}
		if !present {
			value = boolean
			present = true
			continue
		}
		if value != boolean {
			return false, true, false
		}
	}
	return value, present, consistent
}

func consistentJSONStatus(object jsonObject, keys ...string) (status string, outcome purchaseOutcome, present, consistent bool) {
	consistent = true
	for _, candidate := range jsonAliasValues(object, keys...) {
		text, ok := candidate.(string)
		if !ok {
			return "", purchaseUnknown, true, false
		}
		normalized := collapseSpace(text)
		candidateOutcome := exactJSONPurchaseStatus(normalized)
		if candidateOutcome == purchaseUnknown {
			return "", purchaseUnknown, true, false
		}
		candidateStatus := "accepted"
		if candidateOutcome == purchaseRejected {
			candidateStatus = "rejected"
		} else if containsAny(strings.ToLower(normalized), "pending", "در انتظار") {
			candidateStatus = "pending"
		}
		if !present {
			outcome = candidateOutcome
			status = candidateStatus
			present = true
		} else if outcome != candidateOutcome || status != candidateStatus {
			return "", purchaseUnknown, true, false
		}
	}
	return status, outcome, present, consistent
}

func consistentJSONOrderID(object jsonObject, keys ...string) (orderID string, present, consistent bool) {
	consistent = true
	for _, candidate := range jsonAliasValues(object, keys...) {
		var text string
		switch typed := candidate.(type) {
		case string:
			text = typed
		case json.Number:
			text = typed.String()
		default:
			return "", true, false
		}
		text = strings.TrimSpace(text)
		if !validPurchaseOrderID(text) {
			return "", true, false
		}
		if !present {
			orderID = text
			present = true
			continue
		}
		if orderID != text {
			return "", true, false
		}
	}
	return orderID, present, consistent
}
