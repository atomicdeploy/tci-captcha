// Package legacy implements the HTML client for TCI's legacy ADSL/VDSL
// customer panel at https://internet.tci.ir/panel/.
package legacy

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"time"

	tci "github.com/atomicdeploy/tci-captcha"
	"github.com/atomicdeploy/tci-captcha/captcha"
)

const (
	defaultBaseURL      = "https://internet.tci.ir/panel/"
	defaultTimeout      = 20 * time.Second
	defaultHTMLLimit    = int64(2 << 20) // 2 MiB
	defaultCaptchaLimit = int64(1 << 20) // 1 MiB
	defaultQuoteTTL     = 5 * time.Minute
	maximumQuoteTTL     = time.Hour
	maxResponseLimit    = int64(64 << 20)
	maxRedirects        = 5
	maxDiscoveredOffers = 512
)

// Option configures a Client. The defaults are suitable for the public TCI
// endpoint. The injection options also make it possible to test against a
// loopback HTTP server without weakening the production HTTPS policy.
type Option func(*options) error

type options struct {
	baseURL        string
	httpClient     *http.Client
	timeout        time.Duration
	htmlLimit      int64
	captchaLimit   int64
	quoteTTL       time.Duration
	now            func() time.Time
	captchaProfile captcha.Profile
}

// WithBaseURL replaces the panel URL. Plain HTTP is accepted only for a
// loopback host, which is useful for hermetic tests.
func WithBaseURL(raw string) Option {
	return func(o *options) error {
		o.baseURL = raw
		return nil
	}
}

// WithHTTPClient injects transport, timeout, and redirect settings. The value
// is shallow-cloned and the caller's client is never mutated. A custom
// RoundTripper must not retry POST requests: transport-level retries are
// outside this client's at-most-once purchase guard. Its Jar and
// cookies are intentionally not imported: every legacy Client receives a
// private jar, and every explicit Login starts with another fresh private jar,
// so portal accounts and session secrets cannot cross client boundaries.
func WithHTTPClient(client *http.Client) Option {
	return func(o *options) error {
		if client == nil {
			return errors.New("legacy: HTTP client is nil")
		}
		o.httpClient = client
		return nil
	}
}

// WithTimeout sets a whole-request timeout, including redirects and response
// reading.
func WithTimeout(timeout time.Duration) Option {
	return func(o *options) error {
		if timeout <= 0 {
			return errors.New("legacy: timeout must be positive")
		}
		o.timeout = timeout
		return nil
	}
}

// WithResponseLimits bounds HTML and captcha bodies respectively.
func WithResponseLimits(htmlBytes, captchaBytes int64) Option {
	return func(o *options) error {
		if htmlBytes <= 0 || captchaBytes <= 0 || htmlBytes > maxResponseLimit || captchaBytes > maxResponseLimit {
			return fmt.Errorf("legacy: response limits must be between 1 and %d bytes", maxResponseLimit)
		}
		o.htmlLimit = htmlBytes
		o.captchaLimit = captchaBytes
		return nil
	}
}

// WithQuoteTTL sets how long an observed purchase form remains eligible for
// explicit confirmation.
func WithQuoteTTL(ttl time.Duration) Option {
	return func(o *options) error {
		if ttl <= 0 || ttl > maximumQuoteTTL {
			return fmt.Errorf("legacy: quote TTL must be between 1ns and %s", maximumQuoteTTL)
		}
		o.quoteTTL = ttl
		return nil
	}
}

// WithCaptchaProfile binds the client to a validated legacy-portal CAPTCHA
// profile. This allows a versioned model artifact to carry its exact image,
// answer, normalization, and confidence contract into login.
func WithCaptchaProfile(profile captcha.Profile) Option {
	return func(o *options) error {
		if err := validateCaptchaProfile(profile); err != nil {
			return err
		}
		o.captchaProfile = profile
		return nil
	}
}

func validateCaptchaProfile(profile captcha.Profile) error {
	if err := profile.Validate(); err != nil {
		return fmt.Errorf("legacy: invalid CAPTCHA profile: %w", err)
	}
	expected := captcha.LegacyProfile()
	if profile.Name != expected.Name ||
		profile.Width != expected.Width ||
		profile.Height != expected.Height ||
		profile.MaxImageBytes != expected.MaxImageBytes ||
		profile.MaxPixels != expected.MaxPixels {
		return fmt.Errorf("legacy: CAPTCHA profile name, dimensions, and resource limits must match the built-in %q contract: %w", expected.Name, captcha.ErrInvalidProfile)
	}
	return nil
}

// Client is a cookie-backed client for the legacy TCI panel.
type Client struct {
	solver         captcha.Solver
	captchaProfile captcha.Profile
	base           *url.URL
	http           *http.Client

	htmlLimit    int64
	captchaLimit int64
	quoteTTL     time.Duration
	now          func() time.Time
	quoteKey     [32]byte

	// operation serializes complete public session operations. A channel is
	// used instead of sync.Mutex so callers can stop waiting through Context.
	operation  chan struct{}
	httpMu     sync.RWMutex
	stateMu    sync.Mutex
	loggedIn   bool
	generation uint64
	prepared   map[string]preparedPurchase
}

var _ tci.Portal = (*Client)(nil)

// New constructs a defensively configured legacy portal client.
func New(solver captcha.Solver, opts ...Option) (*Client, error) {
	if solver == nil {
		return nil, errors.New("legacy: captcha solver is nil")
	}

	cfg := options{
		baseURL:        defaultBaseURL,
		timeout:        defaultTimeout,
		htmlLimit:      defaultHTMLLimit,
		captchaLimit:   defaultCaptchaLimit,
		quoteTTL:       defaultQuoteTTL,
		now:            time.Now,
		captchaProfile: captcha.LegacyProfile(),
	}
	for _, opt := range opts {
		if opt == nil {
			return nil, errors.New("legacy: nil option")
		}
		if err := opt(&cfg); err != nil {
			return nil, err
		}
	}
	if err := validateCaptchaProfile(cfg.captchaProfile); err != nil {
		return nil, err
	}

	base, err := parseBaseURL(cfg.baseURL)
	if err != nil {
		return nil, err
	}

	var hc http.Client
	if cfg.httpClient != nil {
		hc = *cfg.httpClient
	}
	jar, jarErr := cookiejar.New(nil)
	if jarErr != nil {
		return nil, fmt.Errorf("legacy: create private cookie jar: %w", jarErr)
	}
	hc.Jar = jar
	if hc.Timeout <= 0 || cfg.timeout < hc.Timeout {
		hc.Timeout = cfg.timeout
	}
	callerRedirect := hc.CheckRedirect
	hc.CheckRedirect = strictRedirectPolicy(base, callerRedirect)

	operation := make(chan struct{}, 1)
	operation <- struct{}{}
	c := &Client{
		solver:         solver,
		captchaProfile: cfg.captchaProfile,
		base:           base,
		http:           &hc,
		htmlLimit:      cfg.htmlLimit,
		captchaLimit:   cfg.captchaLimit,
		quoteTTL:       cfg.quoteTTL,
		now:            cfg.now,
		operation:      operation,
		prepared:       make(map[string]preparedPurchase),
	}
	if _, err := rand.Read(c.quoteKey[:]); err != nil {
		return nil, fmt.Errorf("legacy: initialize confirmation key: %w", err)
	}
	return c, nil
}

// NewClient is an explicit-name alias for New.
func NewClient(solver captcha.Solver, opts ...Option) (*Client, error) {
	return New(solver, opts...)
}

func parseBaseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("legacy: invalid base URL: %w", err)
	}
	if u.Scheme == "" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("legacy: base URL must be an absolute URL without credentials, query, or fragment")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopbackHost(u.Hostname())) {
		return nil, errors.New("legacy: base URL must use HTTPS (HTTP is allowed only on loopback)")
	}
	if !strings.HasSuffix(u.Path, "/") {
		u.Path += "/"
	}
	u.RawPath = ""
	return u, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func strictRedirectPolicy(base *url.URL, caller func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if err := validateRedirectRequest(base, req, via); err != nil {
			return err
		}
		if caller != nil {
			if err := caller(req, via); err != nil {
				return err
			}
		}
		// CheckRedirect receives a mutable request. Revalidate after the caller's
		// policy so it cannot accidentally move the request off-origin or
		// downgrade HTTPS after the initial safety check.
		return validateRedirectRequest(base, req, via)
	}
}

func validateRedirectRequest(base *url.URL, req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("%w: too many redirects", tci.ErrProtocolChanged)
	}
	if req == nil || req.URL == nil || req.URL.User != nil || !sameOrigin(base, req.URL) {
		return fmt.Errorf("%w: redirect left the configured origin", tci.ErrProtocolChanged)
	}
	if base.Scheme == "https" && req.URL.Scheme != "https" {
		return fmt.Errorf("%w: redirect downgraded HTTPS", tci.ErrProtocolChanged)
	}
	switch req.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		// Redirects are navigation only. Reject a body even on a nominally safe
		// method because a caller-supplied redirect hook can mutate the request.
		if req.Body != nil && req.Body != http.NoBody {
			return fmt.Errorf("%w: redirect attached an unexpected request body", tci.ErrProtocolChanged)
		}
	default:
		return fmt.Errorf("%w: redirect attempted a non-idempotent method", tci.ErrProtocolChanged)
	}
	return nil
}

func sameOrigin(a, b *url.URL) bool {
	return a != nil && b != nil && strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}

func (c *Client) resolveObserved(page *url.URL, ref string) (*url.URL, error) {
	refURL, err := url.Parse(strings.TrimSpace(ref))
	if err != nil || refURL.String() == "" {
		return nil, fmt.Errorf("%w: malformed observed URL", tci.ErrProtocolChanged)
	}
	resolved := page.ResolveReference(refURL)
	if resolved.User != nil || !sameOrigin(c.base, resolved) {
		return nil, fmt.Errorf("%w: observed URL left the configured origin", tci.ErrProtocolChanged)
	}
	if c.base.Scheme == "https" && resolved.Scheme != "https" {
		return nil, fmt.Errorf("%w: observed URL downgraded HTTPS", tci.ErrProtocolChanged)
	}
	return resolved, nil
}

type page struct {
	URL         *url.URL
	StatusCode  int
	ContentType string
	Body        []byte
}

func (c *Client) get(ctx context.Context, target *url.URL, limit int64, accept string) (page, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return page{}, fmt.Errorf("legacy: build request: %w", err)
	}
	req.Header.Set("Accept", accept)
	return c.do(req, limit)
}

func (c *Client) postFormFrom(ctx context.Context, target *url.URL, values url.Values, source *url.URL) (page, error) {
	c.httpMu.RLock()
	defer c.httpMu.RUnlock()
	return c.postFormWithClient(ctx, c.http, target, values, source)
}

func (c *Client) postFormWithClient(ctx context.Context, client *http.Client, target *url.URL, values url.Values, source *url.URL) (page, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), strings.NewReader(values.Encode()))
	if err != nil {
		return page{}, fmt.Errorf("legacy: build form request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	if source != nil && sameOrigin(c.base, source) {
		req.Header.Set("Referer", source.String())
		req.Header.Set("Origin", c.base.Scheme+"://"+c.base.Host)
	}
	return c.doWithClient(client, req, c.htmlLimit)
}

func (c *Client) do(req *http.Request, limit int64) (page, error) {
	c.httpMu.RLock()
	defer c.httpMu.RUnlock()
	return c.doWithClient(c.http, req, limit)
}

func (c *Client) resetCookieJar() error {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return fmt.Errorf("legacy: create fresh private cookie jar: %w", err)
	}
	c.httpMu.Lock()
	c.http.Jar = jar
	c.httpMu.Unlock()
	return nil
}

func checkContext(ctx context.Context) error {
	if ctx == nil {
		return errors.New("legacy: context must not be nil")
	}
	return ctx.Err()
}

// beginOperation acquires the client-wide operation gate without allowing a
// canceled caller to mutate session state or touch the network. The second
// context check covers the race in which both the gate and ctx.Done are ready.
func (c *Client) beginOperation(ctx context.Context) (func(), error) {
	if err := checkContext(ctx); err != nil {
		return nil, err
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.operation:
	}
	if err := ctx.Err(); err != nil {
		c.operation <- struct{}{}
		return nil, err
	}
	return func() { c.operation <- struct{}{} }, nil
}

func (c *Client) requireAuthenticated() error {
	c.stateMu.Lock()
	loggedIn := c.loggedIn
	c.stateMu.Unlock()
	if !loggedIn {
		return fmt.Errorf("%w: Login must succeed before authenticated operations", tci.ErrSessionExpired)
	}
	return nil
}

func (c *Client) doWithClient(client *http.Client, req *http.Request, limit int64) (page, error) {
	req.Header.Set("User-Agent", "tci-captcha/1 (+https://github.com/atomicdeploy/tci-captcha)")
	resp, err := client.Do(req)
	if err != nil {
		return page{}, fmt.Errorf("legacy: %s %s: %w", req.Method, safeRequestURL(req.URL), sanitizeTransportError(err))
	}
	defer resp.Body.Close()

	body, readErr := readBounded(resp.Body, limit)
	p := page{
		URL:         resp.Request.URL,
		StatusCode:  resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		Body:        body,
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		rateErr := fmt.Errorf("%w: portal returned HTTP 429", tci.ErrRateLimited)
		if readErr != nil {
			return p, errors.Join(rateErr, readErr)
		}
		return p, rateErr
	}
	if readErr != nil {
		return p, readErr
	}
	return p, nil
}

// sanitizedTransportError deliberately does not render its cause. net/http
// returns transport failures as *url.Error values whose Error method includes
// the complete request URL, including any query string. Unwrapping the cause
// preserves errors.Is/errors.As classification without allowing that URL to
// escape through a higher-level %w error.
type sanitizedTransportError struct {
	cause error
}

func (err *sanitizedTransportError) Error() string { return "transport request failed" }

func (err *sanitizedTransportError) Unwrap() error { return err.cause }

func sanitizeTransportError(err error) error {
	cause := err
	for {
		urlErr, ok := cause.(*url.Error)
		if !ok || urlErr.Err == nil {
			break
		}
		cause = urlErr.Err
	}
	return &sanitizedTransportError{cause: cause}
}

func safeRequestURL(input *url.URL) string {
	if input == nil {
		return "<unknown>"
	}
	// Observed login and purchase form actions can carry opaque session or CSRF
	// tokens in the path as well as the query. Keep only the origin in errors.
	origin := (&url.URL{Scheme: input.Scheme, Host: input.Host}).String()
	if origin == "" {
		return "<unknown>"
	}
	return origin + "/<redacted-path>"
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	lr := io.LimitReader(r, limit+1)
	body, err := io.ReadAll(lr)
	if err != nil {
		return nil, fmt.Errorf("legacy: read response: %w", err)
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("%w: response exceeded %d bytes", tci.ErrProtocolChanged, limit)
	}
	return body, nil
}

func isSuccessStatus(status int) bool {
	return status >= http.StatusOK && status < http.StatusMultipleChoices
}
