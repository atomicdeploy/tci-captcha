package ftth

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	tci "github.com/atomicdeploy/tci-captcha"
	"golang.org/x/net/html"
)

const maximumDiscoveryPages = 8

var (
	quantityPattern = regexp.MustCompile(`(?i)([0-9۰-۹٠-٩]+(?:[.,٫][0-9۰-۹٠-٩]+)?)\s*(bytes?|kib|mib|gib|tib|kb|mb|gb|tb|b|بایت|کیلوبایت|مگابایت|گیگابایت|ترابایت)`)
	percentPattern  = regexp.MustCompile(`([0-9۰-۹٠-٩]+(?:[.,٫][0-9۰-۹٠-٩]+)?)\s*%`)
)

// Usage returns the remaining traffic displayed by the authenticated portal.
// It follows only same-origin links that the current HTML explicitly labels as
// usage/remaining-traffic pages.
func (client *Client) Usage(ctx context.Context) (tci.Usage, error) {
	if ctx == nil {
		return tci.Usage{}, errors.New("ftth: context must not be nil")
	}
	if err := ctx.Err(); err != nil {
		return tci.Usage{}, err
	}
	if err := client.beginOperation(ctx); err != nil {
		return tci.Usage{}, err
	}
	defer client.endOperation()
	if err := ctx.Err(); err != nil {
		return tci.Usage{}, err
	}
	snapshot := client.snapshot()
	if !snapshot.authenticated || snapshot.pageURL == nil || len(snapshot.pageHTML) == 0 {
		return tci.Usage{}, tci.ErrSessionExpired
	}

	document, err := requireDocument(snapshot.pageHTML)
	if err != nil {
		return tci.Usage{}, err
	}
	if containsLoginForm(document) {
		client.expireSession()
		return tci.Usage{}, tci.ErrSessionExpired
	}
	if usage, ok := parseUsageDocument(document, client.now()); ok {
		return usage, nil
	}

	links := client.discoverReadOnlyUsageLinks(document, snapshot.pageURL)
	for _, link := range links {
		headers := make(http.Header)
		headers.Set("Referer", snapshot.pageURL.String())
		page, requestErr := client.send(ctx, http.MethodGet, link, nil, headers, client.htmlLimit)
		if requestErr != nil {
			return tci.Usage{}, requestErr
		}
		if statusErr := statusError(page.status, false); statusErr != nil {
			if errors.Is(statusErr, tci.ErrSessionExpired) {
				client.expireSession()
			}
			return tci.Usage{}, fmt.Errorf("ftth: fetch usage page: %w", statusErr)
		}
		pageDocument, parseErr := requireDocument(page.body)
		if parseErr != nil {
			return tci.Usage{}, parseErr
		}
		if containsLoginForm(pageDocument) {
			client.expireSession()
			return tci.Usage{}, tci.ErrSessionExpired
		}
		if usage, ok := parseUsageDocument(pageDocument, client.now()); ok {
			return usage, nil
		}
	}

	return tci.Usage{}, fmt.Errorf("%w: no remaining-traffic view was advertised by the portal", tci.ErrUnsupported)
}

func parseUsageDocument(document *html.Node, observedAt time.Time) (tci.Usage, bool) {
	type candidate struct {
		display    string
		bytes      int64
		bytesKnown bool
		score      int
		length     int
	}
	var candidates []candidate
	walk(document, func(node *html.Node) bool {
		if node.Type != html.ElementNode || !isUsageContainer(node.Data) {
			return true
		}
		text := collapseSpace(nodeText(node))
		attributes := elementDescriptor(node)
		valueSource := collapseSpace(text + " " + attributes)
		if valueSource == "" || len([]rune(valueSource)) > 500 {
			return true
		}
		descriptor := strings.ToLower(valueSource)
		score := usageContextScore(descriptor)
		if score == 0 {
			return true
		}
		matches := quantityPattern.FindAllStringSubmatchIndex(valueSource, -1)
		for _, match := range matches {
			display := valueSource[match[0]:match[1]]
			number := valueSource[match[2]:match[3]]
			unit := valueSource[match[4]:match[5]]
			bytesValue, known := quantityBytes(normalizeDigits(number), unit)
			candidates = append(candidates, candidate{
				display:    collapseSpace(display),
				bytes:      bytesValue,
				bytesKnown: known,
				score:      score + 2 + remainingProximityScore(valueSource, match[0], match[1]),
				length:     len([]rune(valueSource)),
			})
		}
		if len(matches) == 0 {
			if match := percentPattern.FindStringSubmatch(valueSource); len(match) > 0 {
				candidates = append(candidates, candidate{
					display: collapseSpace(match[0]),
					score:   score,
					length:  len([]rune(valueSource)),
				})
			}
		}
		return true
	})
	if len(candidates) == 0 {
		return tci.Usage{}, false
	}
	sort.SliceStable(candidates, func(left, right int) bool {
		if candidates[left].score != candidates[right].score {
			return candidates[left].score > candidates[right].score
		}
		return candidates[left].length < candidates[right].length
	})
	selected := candidates[0]
	return tci.Usage{
		Site:       tci.SiteFTTH,
		Display:    selected.display,
		Bytes:      selected.bytes,
		BytesKnown: selected.bytesKnown,
		ObservedAt: observedAt,
	}, true
}

func remainingProximityScore(value string, start, end int) int {
	before := strings.ToLower(value[:start])
	after := strings.ToLower(value[end:])
	remainingKeywords := []string{"remaining", "remain", "available", "balance", "left", "باقیمانده", "باقی مانده", "باقيمانده", "مانده", "قابل استفاده"}
	usedKeywords := []string{"used", "consumed", "consumption", "مصرف شده", "مصرفی", "استفاده شده"}
	remainingBefore, remainingAfter := keywordDistances(before, after, remainingKeywords)
	usedBefore, usedAfter := keywordDistances(before, after, usedKeywords)
	score := 0
	switch {
	case remainingBefore <= 64:
		score += 4
	case remainingBefore <= 192:
		score += 2
	}
	switch {
	case remainingAfter <= 32:
		score += 3
	case remainingAfter <= 96:
		score++
	}
	if usedBefore <= 64 {
		score -= 4
	} else if usedBefore <= 192 {
		score -= 2
	}
	if usedAfter <= 32 {
		score -= 3
	}
	return score
}

func keywordDistances(before, after string, keywords []string) (int, int) {
	missing := len(before) + len(after) + 1_000
	beforeDistance := missing
	afterDistance := missing
	for _, keyword := range keywords {
		if position := strings.LastIndex(before, keyword); position >= 0 && len(before)-position < beforeDistance {
			beforeDistance = len(before) - position
		}
		if position := strings.Index(after, keyword); position >= 0 && position+len(keyword) < afterDistance {
			afterDistance = position + len(keyword)
		}
	}
	return beforeDistance, afterDistance
}

func isUsageContainer(tag string) bool {
	switch strings.ToLower(tag) {
	case "div", "span", "p", "li", "td", "th", "tr", "dt", "dd", "dl", "label", "section", "article":
		return true
	default:
		return false
	}
}

func elementDescriptor(node *html.Node) string {
	var values []string
	for _, attr := range node.Attr {
		key := strings.ToLower(attr.Key)
		if key == "id" || key == "class" || key == "name" || strings.HasPrefix(key, "data-") || strings.HasPrefix(key, "aria-") {
			values = append(values, attr.Val)
		}
	}
	return strings.Join(values, " ")
}

func usageContextScore(value string) int {
	normalized := strings.ToLower(value)
	remaining := containsAny(normalized,
		"remaining", "remain", "available", "balance", "left",
		"باقیمانده", "باقی مانده", "باقيمانده", "مانده", "قابل استفاده")
	traffic := containsAny(normalized,
		"traffic", "usage", "quota", "volume", "data",
		"ترافیک", "ترافيک", "مصرف", "حجم", "اینترنت", "اينترنت")
	switch {
	case remaining && traffic:
		return 6
	case remaining:
		return 4
	case traffic && containsAny(normalized, "remainingusage", "remainingtraffic", "usage-left", "quota-left"):
		return 5
	default:
		return 0
	}
}

func containsAny(value string, needles ...string) bool {
	for _, needle := range needles {
		if strings.Contains(value, needle) {
			return true
		}
	}
	return false
}

func normalizeDigits(value string) string {
	var builder strings.Builder
	for _, character := range value {
		switch {
		case character >= '۰' && character <= '۹':
			builder.WriteRune('0' + (character - '۰'))
		case character >= '٠' && character <= '٩':
			builder.WriteRune('0' + (character - '٠'))
		case character == '٫':
			builder.WriteByte('.')
		case character == '٬':
			// Arabic thousands separator.
		case character == '\u200c' || unicode.IsSpace(character):
			builder.WriteByte(' ')
		default:
			builder.WriteRune(character)
		}
	}
	return collapseSpace(builder.String())
}

func quantityBytes(number, unit string) (int64, bool) {
	if strings.Contains(number, ",") {
		// A comma can be either a decimal mark or a thousands separator.
		// Preserve the display value, but do not guess a byte count.
		return 0, false
	}
	value, err := strconv.ParseFloat(number, 64)
	if err != nil || math.IsNaN(value) || math.IsInf(value, 0) || value < 0 {
		return 0, false
	}
	multiplier, known := unitMultiplier(strings.ToLower(unit))
	if !known || value > float64(math.MaxInt64)/float64(multiplier) {
		return 0, false
	}
	bytesValue := value * float64(multiplier)
	rounded := math.Round(bytesValue)
	if math.Abs(bytesValue-rounded) > 1e-6 {
		return 0, false
	}
	return int64(rounded), true
}

func unitMultiplier(unit string) (int64, bool) {
	switch strings.ToLower(strings.TrimSpace(unit)) {
	case "b", "byte", "bytes", "بایت":
		return 1, true
	case "kb", "کیلوبایت":
		return 1 << 10, true
	case "mb", "مگابایت":
		return 1 << 20, true
	case "gb", "گیگابایت":
		return 1 << 30, true
	case "tb", "ترابایت":
		return 1 << 40, true
	case "kib":
		return 1 << 10, true
	case "mib":
		return 1 << 20, true
	case "gib":
		return 1 << 30, true
	case "tib":
		return 1 << 40, true
	default:
		return 0, false
	}
}

func (client *Client) discoverReadOnlyUsageLinks(document *html.Node, documentURL *url.URL) []*url.URL {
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
		descriptor := strings.ToLower(nodeText(anchor) + " " + href + " " + elementDescriptor(anchor))
		if !containsAny(descriptor, "usage", "traffic", "quota", "remaining", "volume", "مصرف", "ترافیک", "ترافيک", "حجم", "باقیمانده", "باقيمانده") {
			continue
		}
		if containsAny(descriptor, "buy", "order", "purchase", "checkout", "payment", "delete", "logout", "خرید", "سفارش", "پرداخت", "حذف", "خروج") {
			continue
		}
		resolved, err := client.resolve(documentURL, href)
		if err != nil {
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
