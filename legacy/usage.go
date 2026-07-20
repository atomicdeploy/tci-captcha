package legacy

import (
	"context"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"

	tci "github.com/atomicdeploy/tci-captcha"
	"golang.org/x/net/html"
)

var usageQuantityRE = regexp.MustCompile(`(?i)([0-9۰-۹٠-٩][0-9۰-۹٠-٩\s,٬]*(?:[\.٫][0-9۰-۹٠-٩\s]+)?)\s*(ترابایت|ترا\s*بایت|گیگابایت|گیگا\s*بایت|مگابایت|مگا\s*بایت|کیلوبایت|کیلو\s*بایت|بایت|tib|gib|mib|kib|tb|gb|mb|kb|bytes?)`)

var usageLabels = []string{
	"میزان ترافیک رزرو شما",
	"ترافیک رزرو شما",
	"حجم باقی مانده",
	"حجم باقیمانده",
	"ترافیک باقی مانده",
	"ترافیک باقیمانده",
	"مانده ترافیک",
	"remaining traffic",
	"remaining volume",
}

// Usage reads the authenticated dashboard and extracts the observed remaining
// traffic. It follows only explicitly observed, read-only GET links when the
// dashboard itself does not contain the value.
func (c *Client) Usage(ctx context.Context) (tci.Usage, error) {
	release, err := c.beginOperation(ctx)
	if err != nil {
		return tci.Usage{}, err
	}
	defer release()
	if err := c.requireAuthenticated(); err != nil {
		return tci.Usage{}, err
	}
	p, doc, err := c.authenticatedGET(ctx, c.base)
	if err != nil {
		return tci.Usage{}, err
	}
	if usage, found, parseErr := c.parseUsage(doc); found || parseErr != nil {
		return usage, parseErr
	}

	links, err := c.readOnlyLinks(doc, p.URL, linkLooksLikeUsage)
	if err != nil {
		return tci.Usage{}, err
	}
	for index, target := range links {
		if index >= 6 {
			break
		}
		_, linkedDoc, fetchErr := c.authenticatedGET(ctx, target)
		if fetchErr != nil {
			return tci.Usage{}, fetchErr
		}
		if usage, found, parseErr := c.parseUsage(linkedDoc); found || parseErr != nil {
			return usage, parseErr
		}
	}

	return tci.Usage{}, fmt.Errorf("%w: remaining-traffic label or value was not found", tci.ErrProtocolChanged)
}

func (c *Client) authenticatedGET(ctx context.Context, target *url.URL) (page, *html.Node, error) {
	if err := c.requireAuthenticated(); err != nil {
		return page{}, nil, err
	}
	p, err := c.get(ctx, target, c.htmlLimit, "text/html,application/xhtml+xml")
	if err != nil {
		return page{}, nil, err
	}
	if p.StatusCode == http.StatusUnauthorized || p.StatusCode == http.StatusForbidden {
		c.expireSession()
		return page{}, nil, fmt.Errorf("%w: portal returned HTTP %d", tci.ErrSessionExpired, p.StatusCode)
	}
	if !isSuccessStatus(p.StatusCode) {
		return page{}, nil, fmt.Errorf("%w: panel returned HTTP %d", tci.ErrProtocolChanged, p.StatusCode)
	}
	doc, err := parseHTML(p.Body)
	if err != nil {
		return page{}, nil, err
	}
	if _, isLogin := loginForm(doc); isLogin {
		c.expireSession()
		return page{}, nil, fmt.Errorf("%w: portal returned the login page", tci.ErrSessionExpired)
	}
	if !hasAuthenticatedMarker(doc, p.URL) {
		c.expireSession()
		return page{}, nil, fmt.Errorf("%w: authenticated marker is missing", tci.ErrProtocolChanged)
	}
	return p, doc, nil
}

func (c *Client) parseUsage(doc *html.Node) (tci.Usage, bool, error) {
	type candidate struct {
		text string
	}
	var candidates []candidate
	for _, n := range collect(doc, func(n *html.Node) bool {
		if n.Type != html.ElementNode {
			return false
		}
		switch strings.ToLower(n.Data) {
		case "h1", "h2", "h3", "h4", "h5", "h6", "p", "li", "td", "th":
			return true
		default:
			return false
		}
	}) {
		text := visibleText(n)
		if hasUsageLabel(text) {
			candidates = append(candidates, candidate{text: text})
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		return len([]rune(candidates[i].text)) < len([]rune(candidates[j].text))
	})
	candidates = append(candidates, candidate{text: visibleText(doc)})

	for _, label := range usageLabels {
		for _, candidate := range candidates {
			display, number, unit, ok := usageNearLabel(candidate.text, label)
			if !ok {
				continue
			}
			if number == "" && unit == "" {
				return tci.Usage{
					Site:       tci.SiteInternet,
					Display:    display,
					BytesKnown: false,
					ObservedAt: c.now(),
				}, true, nil
			}
			bytes, known, err := quantityBytes(number, unit)
			if err != nil {
				return tci.Usage{}, true, err
			}
			return tci.Usage{
				Site:       tci.SiteInternet,
				Display:    display,
				Bytes:      bytes,
				BytesKnown: known,
				ObservedAt: c.now(),
			}, true, nil
		}
	}
	return tci.Usage{}, false, nil
}

func hasUsageLabel(text string) bool {
	lower := strings.ToLower(normalizeSpace(text))
	for _, label := range usageLabels {
		if strings.Contains(lower, strings.ToLower(label)) {
			return true
		}
	}
	return false
}

func usageNearLabel(text, label string) (display, number, unit string, ok bool) {
	text = normalizeSpace(text)
	lower := strings.ToLower(text)
	needle := strings.ToLower(label)
	index := strings.Index(lower, needle)
	if index < 0 {
		return "", "", "", false
	}

	// HTML source order is normally label then value. Limit the window so a
	// price or unrelated account number elsewhere on the page cannot be used.
	after := []rune(text[index+len(label):])
	if len(after) > 120 {
		after = after[:120]
	}
	if match := usageQuantityRE.FindStringSubmatch(string(after)); match != nil {
		return normalizeSpace(match[1] + " " + match[2]), match[1], match[2], true
	}
	afterLower := strings.ToLower(string(after))
	for _, special := range []string{"نامحدود", "unlimited"} {
		if strings.Contains(afterLower, special) {
			return special, "", "", true
		}
	}

	before := []rune(text[:index])
	if len(before) > 80 {
		before = before[len(before)-80:]
	}
	matches := usageQuantityRE.FindAllStringSubmatch(string(before), -1)
	if len(matches) == 0 {
		beforeLower := strings.ToLower(string(before))
		for _, special := range []string{"نامحدود", "unlimited"} {
			if strings.Contains(beforeLower, special) {
				return special, "", "", true
			}
		}
		return "", "", "", false
	}
	match := matches[len(matches)-1]
	return normalizeSpace(match[1] + " " + match[2]), match[1], match[2], true
}

func quantityBytes(number, unit string) (int64, bool, error) {
	normalizedNumber, err := normalizeNumber(number)
	if err != nil {
		return 0, false, fmt.Errorf("%w: invalid remaining-traffic number", tci.ErrProtocolChanged)
	}
	rational, ok := new(big.Rat).SetString(normalizedNumber)
	if !ok || rational.Sign() < 0 {
		return 0, false, fmt.Errorf("%w: invalid remaining-traffic number", tci.ErrProtocolChanged)
	}

	unitKey := strings.ToLower(strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || r == '\u200c' || r == '\u200d' {
			return -1
		}
		return r
	}, unit))
	var multiplier int64
	switch unitKey {
	case "بایت", "byte", "bytes":
		multiplier = 1
	case "کیلوبایت", "kb", "kib":
		multiplier = 1 << 10
	case "مگابایت", "mb", "mib":
		multiplier = 1 << 20
	case "گیگابایت", "gb", "gib":
		multiplier = 1 << 30
	case "ترابایت", "tb", "tib":
		multiplier = 1 << 40
	default:
		return 0, false, nil
	}
	rational.Mul(rational, new(big.Rat).SetInt64(multiplier))
	if !rational.IsInt() || !rational.Num().IsInt64() {
		return 0, false, fmt.Errorf("%w: remaining traffic is outside the supported byte range", tci.ErrProtocolChanged)
	}
	return rational.Num().Int64(), true, nil
}

func normalizeNumber(value string) (string, error) {
	var b strings.Builder
	for _, r := range value {
		switch {
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		case r >= '۰' && r <= '۹':
			b.WriteRune('0' + r - '۰')
		case r >= '٠' && r <= '٩':
			b.WriteRune('0' + r - '٠')
		case r == '٫':
			b.WriteRune('.')
		case r == '٬' || unicode.IsSpace(r):
			continue
		case r == '.' || r == ',':
			b.WriteRune(r)
		default:
			return "", fmt.Errorf("unexpected character %q", r)
		}
	}
	s := b.String()
	if strings.Contains(s, ".") {
		s = strings.ReplaceAll(s, ",", "")
	} else if comma := strings.LastIndexByte(s, ','); comma >= 0 {
		if strings.Count(s, ",") == 1 && len(s)-comma-1 != 3 {
			s = s[:comma] + "." + s[comma+1:]
		} else {
			s = strings.ReplaceAll(s, ",", "")
		}
	}
	if s == "" || strings.Count(s, ".") > 1 {
		return "", fmt.Errorf("invalid number")
	}
	return s, nil
}

func (c *Client) readOnlyLinks(doc *html.Node, pageURL *url.URL, predicate func(string, string) bool) ([]*url.URL, error) {
	seen := make(map[string]bool)
	var result []*url.URL
	for _, link := range collect(doc, func(n *html.Node) bool { return element(n, "a") }) {
		href, ok := attr(link, "href")
		if !ok || strings.TrimSpace(href) == "" || strings.HasPrefix(strings.TrimSpace(href), "#") {
			continue
		}
		text := visibleText(link)
		if !predicate(text, href) {
			continue
		}
		target, err := c.resolveObserved(pageURL, href)
		if err != nil {
			return nil, err
		}
		target.Fragment = ""
		if !seen[target.String()] && target.String() != pageURL.String() {
			seen[target.String()] = true
			result = append(result, target)
		}
	}
	return result, nil
}

func linkLooksLikeUsage(text, href string) bool {
	combined := strings.ToLower(normalizeSpace(text + " " + href))
	if containsAny(combined, "logout", "signout", "خروج", "خرید", "پرداخت", "شارژ", "تمدید", "quickpay", "purchase", "payment") {
		return false
	}
	return containsAny(combined, "ترافیک", "مصرف", "حجم", "usage", "traffic", "dashboard")
}
