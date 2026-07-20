// Package ftth implements a client for the TCI FTTH customer portal.
//
// The portal does not publish a stable API contract. Consequently the client
// learns form actions and field names from HTML served in the current session;
// it never guesses state-changing endpoints.
package ftth

import (
	"context"
	"crypto/rand"
	"crypto/tls"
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
	defaultBaseURL       = "https://myftth.tci.ir/login/"
	defaultTimeout       = 30 * time.Second
	defaultHTMLLimit     = int64(4 << 20)
	defaultImageLimit    = int64(2 << 20)
	defaultQuoteTTL      = 5 * time.Minute
	maximumQuoteTTL      = time.Hour
	maximumResponseLimit = int64(64 << 20)
	maximumRedirectCount = 10
)

// Option configures a Client.
type Option func(*clientConfig) error

type clientConfig struct {
	baseURL        string
	http           *http.Client
	timeout        time.Duration
	timeoutSet     bool
	htmlLimit      int64
	imageLimit     int64
	quoteTTL       time.Duration
	now            func() time.Time
	captchaProfile captcha.Profile
}

// WithBaseURL overrides the portal entry point. Plain HTTP is accepted only
// for a loopback host, which makes httptest injection possible without
// weakening production transport security.
func WithBaseURL(rawURL string) Option {
	return func(cfg *clientConfig) error {
		if strings.TrimSpace(rawURL) == "" {
			return errors.New("ftth: base URL must not be empty")
		}
		cfg.baseURL = rawURL
		return nil
	}
}

// WithHTTPClient supplies transport, timeout, and redirect settings. The value
// is shallow-cloned and the caller's client is not mutated. A custom
// RoundTripper must not retry POST requests; transport-level retries are
// outside this client's at-most-once purchase guard. Its Jar and cookies are
// intentionally not imported: every FTTH Client receives a private fresh jar
// so portal accounts and session secrets cannot cross client boundaries.
func WithHTTPClient(httpClient *http.Client) Option {
	return func(cfg *clientConfig) error {
		if httpClient == nil {
			return errors.New("ftth: HTTP client must not be nil")
		}
		cfg.http = httpClient
		return nil
	}
}

// WithTimeout sets the end-to-end timeout used by the cloned HTTP client.
func WithTimeout(timeout time.Duration) Option {
	return func(cfg *clientConfig) error {
		if timeout <= 0 {
			return errors.New("ftth: timeout must be positive")
		}
		cfg.timeout = timeout
		cfg.timeoutSet = true
		return nil
	}
}

// WithResponseLimits bounds HTML and CAPTCHA image response bodies.
func WithResponseLimits(htmlBytes, imageBytes int64) Option {
	return func(cfg *clientConfig) error {
		if htmlBytes <= 0 || imageBytes <= 0 || htmlBytes > maximumResponseLimit || imageBytes > maximumResponseLimit {
			return fmt.Errorf("ftth: response limits must be between 1 and %d bytes", maximumResponseLimit)
		}
		cfg.htmlLimit = htmlBytes
		cfg.imageLimit = imageBytes
		return nil
	}
}

// WithQuoteTTL controls how long a prepared purchase remains confirmable.
func WithQuoteTTL(ttl time.Duration) Option {
	return func(cfg *clientConfig) error {
		if ttl <= 0 || ttl > maximumQuoteTTL {
			return fmt.Errorf("ftth: quote TTL must be between 1ns and %s", maximumQuoteTTL)
		}
		cfg.quoteTTL = ttl
		return nil
	}
}

// WithCaptchaProfile binds the client to a validated FTTH CAPTCHA profile.
// This is intended for a model whose versioned artifact carries portal-specific
// dimensions, alphabet, normalization, and confidence constraints.
func WithCaptchaProfile(profile captcha.Profile) Option {
	return func(cfg *clientConfig) error {
		if err := validateCaptchaProfile(profile); err != nil {
			return err
		}
		cfg.captchaProfile = profile
		return nil
	}
}

func validateCaptchaProfile(profile captcha.Profile) error {
	if err := profile.Validate(); err != nil {
		return fmt.Errorf("ftth: invalid CAPTCHA profile: %w", err)
	}
	expected := captcha.FTTHProfile()
	if profile.Name != expected.Name ||
		profile.Width != expected.Width ||
		profile.Height != expected.Height ||
		profile.MaxImageBytes != expected.MaxImageBytes ||
		profile.MaxPixels != expected.MaxPixels {
		return fmt.Errorf("ftth: CAPTCHA profile name, dimensions, and resource limits must match the built-in %q contract: %w", expected.Name, captcha.ErrInvalidProfile)
	}
	return nil
}

// withClock is intentionally unexported; it gives deterministic package tests
// without making time injection part of the public API.
func withClock(now func() time.Time) Option {
	return func(cfg *clientConfig) error {
		if now == nil {
			return errors.New("ftth: clock must not be nil")
		}
		cfg.now = now
		return nil
	}
}

// Client is a concurrency-safe FTTH portal client. Every public portal
// operation is serialized so reads cannot observe or mutate the shared cookie
// session while a login or purchase confirmation is in flight.
type Client struct {
	baseURL        *url.URL
	http           *http.Client
	solver         captcha.Solver
	captchaProfile captcha.Profile
	htmlLimit      int64
	imageLimit     int64
	quoteTTL       time.Duration
	now            func() time.Time
	quoteKey       [32]byte
	operation      chan struct{}

	loginMu    sync.Mutex
	purchaseMu sync.Mutex
	httpMu     sync.RWMutex
	stateMu    sync.RWMutex
	state      sessionState
	pending    map[string]pendingPurchase
}

var _ tci.Portal = (*Client)(nil)

type sessionState struct {
	generation    uint64
	authenticated bool
	pageURL       *url.URL
	pageHTML      []byte
	offers        map[string]purchaseContract
}

// New constructs an FTTH client using a CAPTCHA solver.
func New(solver captcha.Solver, options ...Option) (*Client, error) {
	if solver == nil {
		return nil, errors.New("ftth: CAPTCHA solver must not be nil")
	}

	cfg := clientConfig{
		baseURL:        defaultBaseURL,
		timeout:        defaultTimeout,
		htmlLimit:      defaultHTMLLimit,
		imageLimit:     defaultImageLimit,
		quoteTTL:       defaultQuoteTTL,
		now:            time.Now,
		captchaProfile: captcha.FTTHProfile(),
	}
	for _, option := range options {
		if option == nil {
			return nil, errors.New("ftth: nil option")
		}
		if err := option(&cfg); err != nil {
			return nil, err
		}
	}
	if err := validateCaptchaProfile(cfg.captchaProfile); err != nil {
		return nil, err
	}

	baseURL, err := validateBaseURL(cfg.baseURL)
	if err != nil {
		return nil, err
	}
	httpClient, err := cloneHTTPClient(cfg.http, cfg.timeout, cfg.timeoutSet, baseURL)
	if err != nil {
		return nil, err
	}

	client := &Client{
		baseURL:        baseURL,
		http:           httpClient,
		solver:         solver,
		captchaProfile: cfg.captchaProfile,
		htmlLimit:      cfg.htmlLimit,
		imageLimit:     cfg.imageLimit,
		quoteTTL:       cfg.quoteTTL,
		now:            cfg.now,
		operation:      make(chan struct{}, 1),
		pending:        make(map[string]pendingPurchase),
	}
	if _, err := rand.Read(client.quoteKey[:]); err != nil {
		return nil, fmt.Errorf("ftth: initialize confirmation key: %w", err)
	}
	return client, nil
}

func (client *Client) beginOperation(ctx context.Context) error {
	select {
	case client.operation <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (client *Client) endOperation() {
	<-client.operation
}

// NewClient is an alias for New.
func NewClient(solver captcha.Solver, options ...Option) (*Client, error) {
	return New(solver, options...)
}

func validateBaseURL(rawURL string) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("ftth: parse base URL: %w", err)
	}
	if parsed.User != nil || parsed.Host == "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("ftth: base URL must contain only an origin and path")
	}
	if parsed.Scheme != "https" {
		if parsed.Scheme != "http" || !isLoopbackHostname(parsed.Hostname()) {
			return nil, errors.New("ftth: base URL must use HTTPS (HTTP is allowed only for loopback tests)")
		}
	}
	if parsed.Path == "" {
		parsed.Path = "/"
	}
	return parsed, nil
}

func isLoopbackHostname(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func cloneHTTPClient(source *http.Client, timeout time.Duration, overrideTimeout bool, baseURL *url.URL) (*http.Client, error) {
	var cloned http.Client
	if source != nil {
		cloned = *source
	} else {
		dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		cloned.Transport = &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           dialer.DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          32,
			MaxIdleConnsPerHost:   8,
			MaxConnsPerHost:       16,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: time.Second,
			ResponseHeaderTimeout: timeout,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		}
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, fmt.Errorf("ftth: create private cookie jar: %w", err)
	}
	cloned.Jar = jar
	if overrideTimeout || source == nil {
		cloned.Timeout = timeout
	} else if cloned.Timeout <= 0 {
		cloned.Timeout = defaultTimeout
	}

	upstreamRedirect := cloned.CheckRedirect
	cloned.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if err := validateRedirectRequest(baseURL, req, via); err != nil {
			return err
		}
		if upstreamRedirect != nil {
			if err := upstreamRedirect(req, via); err != nil {
				return err
			}
		}
		// CheckRedirect receives a mutable request. Revalidate after invoking the
		// caller's policy so it cannot accidentally move the request off-origin
		// or turn a redirected GET into another state-changing request.
		return validateRedirectRequest(baseURL, req, via)
	}
	return &cloned, nil
}

func validateRedirectRequest(baseURL *url.URL, request *http.Request, via []*http.Request) error {
	if len(via) >= maximumRedirectCount {
		return fmt.Errorf("%w: too many redirects", tci.ErrProtocolChanged)
	}
	if request == nil || !sameOrigin(baseURL, request.URL) {
		return fmt.Errorf("%w: redirect left the configured origin", tci.ErrProtocolChanged)
	}
	switch request.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		// Redirects are navigation only. A body on a nominally safe method is
		// also rejected because a caller-supplied redirect hook could attach it.
		if request.Body != nil && request.Body != http.NoBody {
			return fmt.Errorf("%w: redirect attached an unexpected request body", tci.ErrProtocolChanged)
		}
	default:
		return fmt.Errorf("%w: redirect attempted a non-idempotent method", tci.ErrProtocolChanged)
	}
	return nil
}

func sameOrigin(left, right *url.URL) bool {
	if left == nil || right == nil || !strings.EqualFold(left.Scheme, right.Scheme) || !strings.EqualFold(left.Hostname(), right.Hostname()) {
		return false
	}
	return effectivePort(left) == effectivePort(right) && right.User == nil
}

func effectivePort(target *url.URL) string {
	if port := target.Port(); port != "" {
		return port
	}
	if strings.EqualFold(target.Scheme, "https") {
		return "443"
	}
	if strings.EqualFold(target.Scheme, "http") {
		return "80"
	}
	return ""
}

func (client *Client) resolve(documentURL *url.URL, reference string) (*url.URL, error) {
	if documentURL == nil {
		documentURL = client.baseURL
	}
	parsed, err := url.Parse(strings.TrimSpace(reference))
	if err != nil {
		return nil, fmt.Errorf("%w: invalid portal URL", tci.ErrProtocolChanged)
	}
	resolved := documentURL.ResolveReference(parsed)
	resolved.Fragment = ""
	if !sameOrigin(client.baseURL, resolved) {
		return nil, fmt.Errorf("%w: portal URL left the configured origin", tci.ErrProtocolChanged)
	}
	return resolved, nil
}

type responseData struct {
	status      int
	url         *url.URL
	header      http.Header
	body        []byte
	contentType string
}

func (client *Client) send(ctx context.Context, method string, target *url.URL, body io.Reader, headers http.Header, limit int64) (responseData, error) {
	if target == nil || !sameOrigin(client.baseURL, target) {
		return responseData{}, fmt.Errorf("%w: request target left the configured origin", tci.ErrProtocolChanged)
	}
	request, err := http.NewRequestWithContext(ctx, method, target.String(), body)
	if err != nil {
		return responseData{}, fmt.Errorf("%w: could not construct portal request", tci.ErrProtocolChanged)
	}
	if method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions {
		// Do not make a non-idempotent body replayable by net/http.
		request.GetBody = nil
	}
	request.Header.Set("Accept", "text/html,application/xhtml+xml,application/json;q=0.9,image/*;q=0.8")
	request.Header.Set("User-Agent", "tci-captcha/1.0 (+https://github.com/atomicdeploy/tci-captcha)")
	for key, values := range headers {
		for _, value := range values {
			request.Header.Add(key, value)
		}
	}

	var response *http.Response
	func() {
		client.httpMu.RLock()
		defer client.httpMu.RUnlock()
		response, err = client.http.Do(request)
	}()
	if err != nil {
		return responseData{}, sanitizedRequestError(ctx, method, err)
	}
	defer response.Body.Close()

	if limit <= 0 {
		return responseData{}, fmt.Errorf("%w: invalid response limit", tci.ErrProtocolChanged)
	}
	if response.ContentLength > limit {
		return responseData{}, fmt.Errorf("%w: response exceeds the configured limit", tci.ErrProtocolChanged)
	}
	bounded := io.LimitReader(response.Body, limit+1)
	payload, err := io.ReadAll(bounded)
	if err != nil {
		return responseData{}, errors.New("ftth: portal response could not be read")
	}
	if int64(len(payload)) > limit {
		return responseData{}, fmt.Errorf("%w: response exceeds the configured limit", tci.ErrProtocolChanged)
	}

	finalURL := response.Request.URL
	return responseData{
		status:      response.StatusCode,
		url:         finalURL,
		header:      response.Header.Clone(),
		body:        payload,
		contentType: response.Header.Get("Content-Type"),
	}, nil
}

func (client *Client) resetCookieJar() error {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return errors.New("ftth: could not reset the portal cookie jar")
	}
	client.httpMu.Lock()
	client.http.Jar = jar
	client.httpMu.Unlock()
	return nil
}

func sanitizedRequestError(ctx context.Context, method string, err error) error {
	prefix := "ftth: " + strings.ToLower(method) + " request failed"
	causes := []error{redactedTransportError(method, err)}
	if ctxErr := ctx.Err(); ctxErr != nil && !errors.Is(err, ctxErr) {
		causes = append(causes, ctxErr)
	} else {
		var networkError net.Error
		if errors.As(err, &networkError) && networkError.Timeout() && !errors.Is(err, context.DeadlineExceeded) {
			causes = append(causes, context.DeadlineExceeded)
		}
	}
	return &requestFailure{message: prefix, causes: causes}
}

// requestFailure keeps the public rendering independent of its causes. In
// particular, net/http's url.Error renders the complete request URL, which can
// contain opaque action and CSRF tokens. Unwrap still makes errors.Is/As useful.
type requestFailure struct {
	message string
	causes  []error
}

func (failure *requestFailure) Error() string {
	return failure.message
}

func (failure *requestFailure) Unwrap() []error {
	return failure.causes
}

func redactedTransportError(method string, err error) error {
	var requestError *url.Error
	if errors.As(err, &requestError) {
		return &url.Error{
			Op:  strings.ToLower(method),
			URL: "<redacted>",
			Err: &redactedTransportCause{cause: requestError.Err},
		}
	}
	return &redactedTransportCause{cause: err}
}

// redactedTransportCause preserves the underlying error chain and net.Error
// behavior without allowing its possibly URL-bearing Error string to escape
// through the sanitized url.Error.
type redactedTransportCause struct {
	cause error
}

func (cause *redactedTransportCause) Error() string {
	return "portal transport failed"
}

func (cause *redactedTransportCause) Unwrap() error {
	return cause.cause
}

func (cause *redactedTransportCause) Timeout() bool {
	var networkError net.Error
	return errors.As(cause.cause, &networkError) && networkError.Timeout()
}

func statusError(status int, authenticating bool) error {
	switch status {
	case http.StatusTooManyRequests:
		return tci.ErrRateLimited
	case http.StatusUnauthorized, http.StatusForbidden:
		if authenticating {
			return tci.ErrAuthRejected
		}
		return tci.ErrSessionExpired
	}
	if status < 200 || status >= 300 {
		return tci.ErrProtocolChanged
	}
	return nil
}

func (client *Client) replaceState(authenticated bool, pageURL *url.URL, pageHTML []byte) {
	client.stateMu.Lock()
	defer client.stateMu.Unlock()
	clear(client.state.pageHTML)
	generation := client.state.generation + 1
	client.state = sessionState{
		generation:    generation,
		authenticated: authenticated,
		pageURL:       cloneURL(pageURL),
		pageHTML:      append([]byte(nil), pageHTML...),
	}
	clear(client.pending)
}

func (client *Client) expireSession() {
	client.stateMu.Lock()
	defer client.stateMu.Unlock()
	clear(client.state.pageHTML)
	generation := client.state.generation + 1
	client.state = sessionState{generation: generation}
	clear(client.pending)
}

func (client *Client) snapshot() sessionState {
	client.stateMu.RLock()
	defer client.stateMu.RUnlock()
	result := sessionState{
		generation:    client.state.generation,
		authenticated: client.state.authenticated,
		pageURL:       cloneURL(client.state.pageURL),
		pageHTML:      append([]byte(nil), client.state.pageHTML...),
	}
	if client.state.offers != nil {
		result.offers = make(map[string]purchaseContract, len(client.state.offers))
		for key, contract := range client.state.offers {
			result.offers[key] = contract.clone()
		}
	}
	return result
}

func cloneURL(source *url.URL) *url.URL {
	if source == nil {
		return nil
	}
	cloned := *source
	return &cloned
}
