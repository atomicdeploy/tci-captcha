package legacy

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tci "github.com/atomicdeploy/tci-captcha"
	"github.com/atomicdeploy/tci-captcha/captcha"
)

type solverFunc func(context.Context, captcha.Challenge) (captcha.Result, error)

func (f solverFunc) Solve(ctx context.Context, challenge captcha.Challenge) (captcha.Result, error) {
	return f(ctx, challenge)
}

func fixedSolver(answer string) captcha.Solver {
	return solverFunc(func(context.Context, captcha.Challenge) (captcha.Result, error) {
		return captcha.Result{Text: answer, Score: 1, Method: "test"}, nil
	})
}

func customLegacyProfile() captcha.Profile {
	profile := captcha.LegacyProfile()
	profile.MinLength = 4
	profile.MaxLength = 8
	profile.Charset = "0123456789abcdef"
	profile.CasePolicy = captcha.CasePolicyASCIILower
	profile.MinScore = 0.97
	return profile
}

func TestCaptchaProfileOptionValidatesSiteAndCopiesValue(t *testing.T) {
	t.Parallel()
	for _, profile := range []captcha.Profile{{}, captcha.FTTHProfile()} {
		if _, err := New(fixedSolver("12345"), WithCaptchaProfile(profile)); !errors.Is(err, captcha.ErrInvalidProfile) {
			t.Fatalf("WithCaptchaProfile(%+v) error = %v, want ErrInvalidProfile", profile, err)
		}
	}

	profile := customLegacyProfile()
	want := profile
	client, err := New(fixedSolver("12345"), WithCaptchaProfile(profile))
	if err != nil {
		t.Fatalf("New with custom profile: %v", err)
	}
	profile.MinScore = 0
	if client.captchaProfile != want {
		t.Fatalf("stored profile = %+v, want immutable value %+v", client.captchaProfile, want)
	}

	defaultClient, err := New(fixedSolver("12345"))
	if err != nil {
		t.Fatalf("New with default profile: %v", err)
	}
	if defaultClient.captchaProfile != captcha.LegacyProfile() {
		t.Fatalf("default profile = %+v", defaultClient.captchaProfile)
	}
}

func TestCaptchaProfileOptionRejectsAlteredFixedContractBeforeNetwork(t *testing.T) {
	t.Parallel()
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		requests.Add(1)
	}))
	defer server.Close()

	tests := []struct {
		name   string
		mutate func(*captcha.Profile)
	}{
		{name: "width", mutate: func(profile *captcha.Profile) {
			profile.Width++
			profile.MaxPixels = int64(profile.Width * profile.Height)
		}},
		{name: "height", mutate: func(profile *captcha.Profile) {
			profile.Height++
			profile.MaxPixels = int64(profile.Width * profile.Height)
		}},
		{name: "image bytes", mutate: func(profile *captcha.Profile) { profile.MaxImageBytes++ }},
		{name: "pixel budget", mutate: func(profile *captcha.Profile) { profile.MaxPixels++ }},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			profile := customLegacyProfile()
			test.mutate(&profile)
			if err := profile.Validate(); err != nil {
				t.Fatalf("malicious profile should be internally valid: %v", err)
			}
			if _, err := New(fixedSolver("12345"), WithBaseURL(server.URL+"/panel/"), WithCaptchaProfile(profile)); !errors.Is(err, captcha.ErrInvalidProfile) {
				t.Fatalf("New error = %v, want ErrInvalidProfile", err)
			}
		})
	}
	if requests.Load() != 0 {
		t.Fatalf("invalid profiles caused %d network requests", requests.Load())
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestTransportErrorDoesNotLeakFullRequestURL(t *testing.T) {
	t.Parallel()
	transportCause := errors.New("connection refused")
	httpClient := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, transportCause
	})}
	client, err := New(
		fixedSolver("12345"),
		WithBaseURL("http://127.0.0.1/panel/"),
		WithHTTPClient(httpClient),
	)
	if err != nil {
		t.Fatal(err)
	}
	target, err := url.Parse("http://127.0.0.1/panel/login/secret-path-token?subscriber=secret-account&token=secret-query-token")
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.get(context.Background(), target, defaultHTMLLimit, "text/html")
	if err == nil {
		t.Fatal("transport failure unexpectedly succeeded")
	}
	if !errors.Is(err, transportCause) {
		t.Fatalf("transport cause was not preserved: %v", err)
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		t.Fatalf("transport error retained a URL-bearing *url.Error: %v", urlErr)
	}
	for _, secret := range []string{"secret-account", "secret-path-token", "secret-query-token", "subscriber=", "token=", "/panel/login/"} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("transport error leaked %q: %v", secret, err)
		}
	}
	if !strings.Contains(err.Error(), "GET http://127.0.0.1/<redacted-path>: transport request failed") {
		t.Fatalf("transport error lost safe request context: %v", err)
	}
}

func newTestClient(t *testing.T, server *httptest.Server, solver captcha.Solver, options ...Option) *Client {
	t.Helper()
	options = append([]Option{WithBaseURL(server.URL + "/panel/"), WithHTTPClient(server.Client())}, options...)
	client, err := New(solver, options...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return client
}

func markLegacyClientAuthenticated(t *testing.T, client *Client) {
	t.Helper()
	client.setLoggedIn(true)
}

func loginHTML(action, captchaURL, redirect string) string {
	return fmt.Sprintf(`<!doctype html><html><body>
		<form action=%q method="POST">
			<input type="hidden" name="redirect" value=%q>
			<input name="username"><input type="password" name="password">
			<img id="loginCaptchaImage" src=%q><input name="captcha">
			<button name="LoginFromWeb">ورود</button>
		</form></body></html>`, action, redirect, captchaURL)
}

func authenticatedHTML(content string) string {
	return `<!doctype html><html><body><a href="/panel/logout">خروج</a>` + content + `</body></html>`
}

func TestPublicMethodsRejectNilContextWithoutNetwork(t *testing.T) {
	t.Parallel()
	var requests atomic.Int32
	var solves atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		requests.Add(1)
	}))
	defer server.Close()
	solver := solverFunc(func(context.Context, captcha.Challenge) (captcha.Result, error) {
		solves.Add(1)
		return captcha.Result{Text: "12345", Score: 1, Method: "test"}, nil
	})
	client := newTestClient(t, server, solver)

	checks := []struct {
		name string
		call func() error
	}{
		{name: "Login", call: func() error {
			//lint:ignore SA1012 deliberate nil-context API regression
			return client.Login(nil, tci.Credentials{Username: "u", Password: "p"})
		}},
		{name: "Usage", call: func() error {
			//lint:ignore SA1012 deliberate nil-context API regression
			_, err := client.Usage(nil)
			return err
		}},
		{name: "ListAddons", call: func() error {
			//lint:ignore SA1012 deliberate nil-context API regression
			_, err := client.ListAddons(nil)
			return err
		}},
		{name: "PreparePurchase", call: func() error {
			//lint:ignore SA1012 deliberate nil-context API regression
			_, err := client.PreparePurchase(nil, "offer")
			return err
		}},
		{name: "ConfirmPurchase", call: func() error {
			//lint:ignore SA1012 deliberate nil-context API regression
			_, err := client.ConfirmPurchase(nil, tci.Quote{}, "confirmation")
			return err
		}},
	}
	for _, check := range checks {
		if err := check.call(); err == nil || !strings.Contains(err.Error(), "context must not be nil") {
			t.Fatalf("%s error = %v, want nil-context rejection", check.name, err)
		}
	}
	if requests.Load() != 0 || solves.Load() != 0 {
		t.Fatalf("nil contexts caused requests=%d solves=%d", requests.Load(), solves.Load())
	}
}

func TestWithHTTPClientUsesPrivateCookieJar(t *testing.T) {
	t.Parallel()
	var callerCookieSeen atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := r.Cookie("caller-only"); err == nil {
			callerCookieSeen.Store(true)
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/panel/":
			http.SetCookie(w, &http.Cookie{Name: "TCISESSID", Value: "private-session", Path: "/"})
			fmt.Fprint(w, loginHTML("/panel/login/session-token", "/panel/captcha", ""))
		case r.Method == http.MethodGet && r.URL.Path == "/panel/captcha":
			cookie, err := r.Cookie("TCISESSID")
			if err != nil || cookie.Value != "private-session" {
				http.Error(w, "missing private session", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "image/png")
			fmt.Fprint(w, "image")
		case r.Method == http.MethodPost && r.URL.Path == "/panel/login/session-token":
			cookie, err := r.Cookie("TCISESSID")
			if err != nil || cookie.Value != "private-session" {
				http.Error(w, "missing private session", http.StatusBadRequest)
				return
			}
			fmt.Fprint(w, authenticatedHTML("dashboard"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	baseURL, err := url.Parse(server.URL + "/panel/")
	if err != nil {
		t.Fatal(err)
	}
	callerJar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	callerJar.SetCookies(baseURL, []*http.Cookie{{Name: "caller-only", Value: "keep", Path: "/"}})
	supplied := &http.Client{Transport: server.Client().Transport, Jar: callerJar, Timeout: 11 * time.Second}
	client, err := New(fixedSolver("12345"), WithBaseURL(baseURL.String()), WithHTTPClient(supplied))
	if err != nil {
		t.Fatal(err)
	}
	if client.http.Jar == callerJar || client.http.Jar == supplied.Jar {
		t.Fatal("legacy client reused the caller's cookie jar")
	}
	if cookies := client.http.Jar.Cookies(baseURL); len(cookies) != 0 {
		t.Fatalf("private jar imported caller cookies: %v", cookies)
	}
	if supplied.Jar != callerJar || supplied.Timeout != 11*time.Second {
		t.Fatal("WithHTTPClient mutated the supplied client")
	}

	if err := client.Login(context.Background(), tci.Credentials{Username: "subscriber", Password: "password"}); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if callerCookieSeen.Load() {
		t.Fatal("a caller-owned cookie was sent to the portal")
	}
	callerCookies := callerJar.Cookies(baseURL)
	if len(callerCookies) != 1 || callerCookies[0].Name != "caller-only" || callerCookies[0].Value != "keep" {
		t.Fatalf("caller jar was mutated: %v", callerCookies)
	}
	privateCookies := client.http.Jar.Cookies(baseURL)
	if len(privateCookies) != 1 || privateCookies[0].Name != "TCISESSID" || privateCookies[0].Value != "private-session" {
		t.Fatalf("private session jar = %v", privateCookies)
	}
}

func TestLoginRejectsUnknownAuthenticatedSession(t *testing.T) {
	t.Parallel()
	var requests atomic.Int32
	var solves atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.SetCookie(w, &http.Cookie{Name: "unknown", Value: "session", Path: "/"})
		fmt.Fprint(w, authenticatedHTML("unknown account"))
	}))
	defer server.Close()
	solver := solverFunc(func(context.Context, captcha.Challenge) (captcha.Result, error) {
		solves.Add(1)
		return captcha.Result{Text: "12345", Score: 1, Method: "test"}, nil
	})
	client := newTestClient(t, server, solver)
	err := client.Login(context.Background(), tci.Credentials{Username: "u", Password: "p"})
	var conflict *ExistingAuthenticatedSessionError
	if !errors.As(err, &conflict) || !errors.Is(err, tci.ErrProtocolChanged) {
		t.Fatalf("Login error = %v, want ExistingAuthenticatedSessionError", err)
	}
	if requests.Load() != 1 || solves.Load() != 0 {
		t.Fatalf("unknown session caused requests=%d solves=%d", requests.Load(), solves.Load())
	}
	client.stateMu.Lock()
	loggedIn, prepared := client.loggedIn, len(client.prepared)
	client.stateMu.Unlock()
	if loggedIn || prepared != 0 {
		t.Fatalf("unknown session retained loggedIn=%t prepared=%d", loggedIn, prepared)
	}
	baseURL, _ := url.Parse(server.URL + "/panel/")
	if cookies := client.http.Jar.Cookies(baseURL); len(cookies) != 0 {
		t.Fatalf("unknown session cookies were retained: %v", cookies)
	}
}

func TestFailedReloginInvalidatesPreparedPurchase(t *testing.T) {
	t.Parallel()
	var loginPosts atomic.Int32
	var purchasePosts atomic.Int32
	dashboard := authenticatedHTML(`<h1>extra traffic</h1>
		<form action="/panel/order" method="POST">
		<input type="hidden" name="offer_id" value="pkg10">
		<span>10 GB - 200000 IRR</span>
		<button type="submit" name="action" value="buy">purchase</button></form>`)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/panel/":
			if cookie, err := r.Cookie("auth"); err == nil && cookie.Value == "good" {
				fmt.Fprint(w, dashboard)
				return
			}
			fmt.Fprint(w, loginHTML("/panel/login/session-token", "/panel/captcha", ""))
		case r.Method == http.MethodGet && r.URL.Path == "/panel/captcha":
			w.Header().Set("Content-Type", "image/png")
			fmt.Fprint(w, "image")
		case r.Method == http.MethodPost && r.URL.Path == "/panel/login/session-token":
			if loginPosts.Add(1) == 1 {
				http.SetCookie(w, &http.Cookie{Name: "auth", Value: "good", Path: "/"})
				fmt.Fprint(w, dashboard)
				return
			}
			fmt.Fprint(w, loginHTML("/panel/login/session-token", "/panel/captcha", ""))
		case r.Method == http.MethodPost && r.URL.Path == "/panel/order":
			purchasePosts.Add(1)
			fmt.Fprint(w, authenticatedHTML("purchase successful"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client := newTestClient(t, server, fixedSolver("12345"))
	credentials := tci.Credentials{Username: "u", Password: "p"}
	if err := client.Login(context.Background(), credentials); err != nil {
		t.Fatalf("first Login: %v", err)
	}
	quote, err := client.PreparePurchase(context.Background(), "pkg10")
	if err != nil {
		t.Fatalf("PreparePurchase: %v", err)
	}
	if err := client.Login(context.Background(), credentials); !errors.Is(err, tci.ErrAuthRejected) {
		t.Fatalf("second Login error = %v, want ErrAuthRejected", err)
	}
	client.stateMu.Lock()
	loggedIn, prepared := client.loggedIn, len(client.prepared)
	client.stateMu.Unlock()
	if loggedIn || prepared != 0 {
		t.Fatalf("failed re-login retained loggedIn=%t prepared=%d", loggedIn, prepared)
	}
	if _, err := client.ConfirmPurchase(context.Background(), quote, quote.ConfirmationDigest); !errors.Is(err, tci.ErrSessionExpired) {
		t.Fatalf("stale ConfirmPurchase error = %v", err)
	}
	if purchasePosts.Load() != 0 {
		t.Fatalf("stale quote submitted %d purchases", purchasePosts.Load())
	}
}

func TestLoginUsesOneCookieBoundObservedContract(t *testing.T) {
	t.Parallel()
	const (
		session = "session-bound-to-captcha"
		token   = "action-token-7f31"
	)
	var captchaFetched atomic.Bool
	var loginPosted atomic.Bool

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/panel/":
			http.SetCookie(w, &http.Cookie{Name: "TCISESSID", Value: session, Path: "/", HttpOnly: true})
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, loginHTML("/panel/login/"+token, "/panel/captcha/?r="+token, "/panel/account"))
		case r.Method == http.MethodGet && r.URL.Path == "/panel/captcha/":
			cookie, err := r.Cookie("TCISESSID")
			if err != nil || cookie.Value != session || r.URL.Query().Get("r") != token {
				http.Error(w, "captcha session mismatch", http.StatusBadRequest)
				return
			}
			captchaFetched.Store(true)
			http.SetCookie(w, &http.Cookie{Name: "captcha-seen", Value: token, Path: "/", HttpOnly: true})
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write([]byte("bounded-image"))
		case r.Method == http.MethodPost && r.URL.Path == "/panel/login/"+token:
			first, firstErr := r.Cookie("TCISESSID")
			second, secondErr := r.Cookie("captcha-seen")
			if firstErr != nil || secondErr != nil || first.Value != session || second.Value != token {
				http.Error(w, "login session mismatch", http.StatusBadRequest)
				return
			}
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			want := url.Values{
				"redirect":     {"/panel/account"},
				"username":     {"00000000000"},
				"password":     {"test-password"},
				"captcha":      {"12345"},
				"LoginFromWeb": {"1"},
			}
			if r.PostForm.Encode() != want.Encode() {
				http.Error(w, "unexpected form: "+r.PostForm.Encode(), http.StatusBadRequest)
				return
			}
			loginPosted.Store(true)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, authenticatedHTML(`<main>پنل مشترک</main>`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	profile := customLegacyProfile()
	boundProfile := profile
	solver := solverFunc(func(_ context.Context, challenge captcha.Challenge) (captcha.Result, error) {
		if !captchaFetched.Load() {
			return captcha.Result{}, errors.New("solver called before captcha fetch")
		}
		if challenge.Site != tci.SiteInternet || challenge.Profile != boundProfile || challenge.ProfileName != boundProfile.Name ||
			challenge.ContentType != "image/png" || string(challenge.Image) != "bounded-image" {
			return captcha.Result{}, fmt.Errorf("unexpected challenge: %+v", challenge)
		}
		return captcha.Result{Text: "۱۲۳۴۵", Score: 1, Method: "test"}, nil
	})
	client := newTestClient(t, server, solver, WithCaptchaProfile(profile))
	profile.MinScore = 0
	err := client.Login(context.Background(), tci.Credentials{Username: "00000000000", Password: "test-password"})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if !loginPosted.Load() {
		t.Fatal("bound login action was not posted")
	}
}

func TestLoginFlowIsSerialized(t *testing.T) {
	t.Parallel()
	var sequence atomic.Int32
	var active atomic.Int32
	var maximum atomic.Int32
	var sessions sync.Map

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/panel/":
			id := sequence.Add(1)
			value := fmt.Sprintf("s%d", id)
			sessions.Store(value, false)
			http.SetCookie(w, &http.Cookie{Name: "flow", Value: value, Path: "/"})
			fmt.Fprint(w, loginHTML("/panel/login/"+value, "/panel/captcha/"+value, ""))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/panel/captcha/"):
			cookie, err := r.Cookie("flow")
			if err != nil || !strings.HasSuffix(r.URL.Path, "/"+cookie.Value) {
				http.Error(w, "wrong flow", http.StatusBadRequest)
				return
			}
			sessions.Store(cookie.Value, true)
			w.Header().Set("Content-Type", "image/png")
			fmt.Fprint(w, "image")
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/panel/login/"):
			cookie, err := r.Cookie("flow")
			seen, _ := sessions.Load(cookie.Value)
			if err != nil || !strings.HasSuffix(r.URL.Path, "/"+cookie.Value) || seen != true {
				http.Error(w, "flow crossed", http.StatusBadRequest)
				return
			}
			fmt.Fprint(w, authenticatedHTML("ok"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	solver := solverFunc(func(context.Context, captcha.Challenge) (captcha.Result, error) {
		current := active.Add(1)
		for {
			old := maximum.Load()
			if current <= old || maximum.CompareAndSwap(old, current) {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
		active.Add(-1)
		return captcha.Result{Text: "12345", Score: 1, Method: "test"}, nil
	})
	client := newTestClient(t, server, solver)

	start := make(chan struct{})
	errs := make(chan error, 2)
	for range 2 {
		go func() {
			<-start
			errs <- client.Login(context.Background(), tci.Credentials{Username: "u", Password: "p"})
		}()
	}
	close(start)
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatalf("Login: %v", err)
		}
	}
	if maximum.Load() != 1 {
		t.Fatalf("maximum simultaneous solves = %d, want 1", maximum.Load())
	}
}

func TestUsageParsesPersianTrafficAndDetectsExpiredSession(t *testing.T) {
	t.Parallel()
	t.Run("Persian decimal", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, authenticatedHTML(`<h5>میزان ترافیک رزرو شما: <strong>۱۲٫۵ گیگابایت</strong></h5>`))
		}))
		defer server.Close()
		client := newTestClient(t, server, fixedSolver("12345"))
		markLegacyClientAuthenticated(t, client)
		usage, err := client.Usage(context.Background())
		if err != nil {
			t.Fatalf("Usage: %v", err)
		}
		if usage.Site != tci.SiteInternet || usage.Display != "۱۲٫۵ گیگابایت" || !usage.BytesKnown || usage.Bytes != int64(25)*(1<<29) {
			t.Fatalf("unexpected usage: %+v", usage)
		}
		if usage.ObservedAt.IsZero() {
			t.Fatal("ObservedAt is zero")
		}
	})

	t.Run("expired", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, loginHTML("/panel/login/token", "/panel/captcha/", ""))
		}))
		defer server.Close()
		client := newTestClient(t, server, fixedSolver("12345"))
		markLegacyClientAuthenticated(t, client)
		_, err := client.Usage(context.Background())
		if !errors.Is(err, tci.ErrSessionExpired) {
			t.Fatalf("Usage error = %v, want ErrSessionExpired", err)
		}
	})
}

func TestResponseLimitsAndTimeouts(t *testing.T) {
	t.Parallel()
	t.Run("HTML limit", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, strings.Repeat("x", 65))
		}))
		defer server.Close()
		client := newTestClient(t, server, fixedSolver("12345"), WithResponseLimits(64, 64))
		err := client.Login(context.Background(), tci.Credentials{Username: "u", Password: "p"})
		if !errors.Is(err, tci.ErrProtocolChanged) {
			t.Fatalf("Login error = %v, want ErrProtocolChanged", err)
		}
	})

	t.Run("captcha limit", func(t *testing.T) {
		var solves atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/panel/" {
				fmt.Fprint(w, loginHTML("/panel/login/token", "/panel/captcha/", ""))
				return
			}
			w.Header().Set("Content-Type", "image/png")
			fmt.Fprint(w, "123456789")
		}))
		defer server.Close()
		solver := solverFunc(func(context.Context, captcha.Challenge) (captcha.Result, error) {
			solves.Add(1)
			return captcha.Result{Text: "12345"}, nil
		})
		client := newTestClient(t, server, solver, WithResponseLimits(1024, 8))
		err := client.Login(context.Background(), tci.Credentials{Username: "u", Password: "p"})
		if !errors.Is(err, tci.ErrProtocolChanged) || solves.Load() != 0 {
			t.Fatalf("Login error = %v, solves = %d", err, solves.Load())
		}
	})

	t.Run("whole request timeout", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(80 * time.Millisecond)
			fmt.Fprint(w, authenticatedHTML("ok"))
		}))
		defer server.Close()
		client := newTestClient(t, server, fixedSolver("12345"), WithTimeout(10*time.Millisecond))
		err := client.Login(context.Background(), tci.Credentials{Username: "u", Password: "p"})
		if err == nil || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Login error = %v, want deadline", err)
		}
	})
}

func TestLowConfidenceIsNeverSubmitted(t *testing.T) {
	t.Parallel()
	var posts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			if r.URL.Path == "/panel/" {
				fmt.Fprint(w, loginHTML("/panel/login/token", "/panel/captcha/", ""))
				return
			}
			w.Header().Set("Content-Type", "image/png")
			fmt.Fprint(w, "image")
		case http.MethodPost:
			posts.Add(1)
			fmt.Fprint(w, authenticatedHTML("unexpected"))
		}
	}))
	defer server.Close()
	profile := customLegacyProfile()
	solver := solverFunc(func(context.Context, captcha.Challenge) (captcha.Result, error) {
		return captcha.Result{Text: "12345", Score: 0.90, Method: "uncertain"}, nil
	})
	client := newTestClient(t, server, solver, WithCaptchaProfile(profile))
	err := client.Login(context.Background(), tci.Credentials{Username: "u", Password: "p"})
	if !errors.Is(err, tci.ErrLowConfidence) || posts.Load() != 0 {
		t.Fatalf("Login error = %v, posts = %d", err, posts.Load())
	}
}

func TestLoginRejectionClassification(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name    string
		message string
		want    error
	}{
		{name: "captcha", message: "کد امنیتی نامعتبر است", want: tci.ErrCaptchaRejected},
		{name: "credentials", message: "نام کاربری نامعتبر است", want: tci.ErrAuthRejected},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/panel/":
					fmt.Fprint(w, loginHTML("/panel/login/token", "/panel/captcha/", ""))
				case r.Method == http.MethodGet && r.URL.Path == "/panel/captcha/":
					w.Header().Set("Content-Type", "image/png")
					fmt.Fprint(w, "image")
				case r.Method == http.MethodPost:
					fmt.Fprint(w, `<div>`+test.message+`</div>`+loginHTML("/panel/login/new-token", "/panel/captcha/new", ""))
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			client := newTestClient(t, server, fixedSolver("12345"))
			err := client.Login(context.Background(), tci.Credentials{Username: "u", Password: "p"})
			if !errors.Is(err, test.want) {
				t.Fatalf("Login error = %v, want %v", err, test.want)
			}
		})
	}
}

func TestHostileRedirectAndObservedURLAreRejected(t *testing.T) {
	t.Parallel()
	var hostileHits atomic.Int32
	hostile := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hostileHits.Add(1)
		fmt.Fprint(w, "should not be reached")
	}))
	defer hostile.Close()

	t.Run("redirect", func(t *testing.T) {
		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, hostile.URL+"/steal", http.StatusFound)
		}))
		defer origin.Close()
		client := newTestClient(t, origin, fixedSolver("12345"))
		err := client.Login(context.Background(), tci.Credentials{Username: "u", Password: "p"})
		if !errors.Is(err, tci.ErrProtocolChanged) {
			t.Fatalf("Login error = %v, want ErrProtocolChanged", err)
		}
	})

	t.Run("form action", func(t *testing.T) {
		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, loginHTML(hostile.URL+"/login", "/panel/captcha/", ""))
		}))
		defer origin.Close()
		client := newTestClient(t, origin, fixedSolver("12345"))
		err := client.Login(context.Background(), tci.Credentials{Username: "u", Password: "p"})
		if !errors.Is(err, tci.ErrProtocolChanged) {
			t.Fatalf("Login error = %v, want ErrProtocolChanged", err)
		}
	})
	if hostileHits.Load() != 0 {
		t.Fatalf("hostile origin received %d requests", hostileHits.Load())
	}
}

func TestAddonListPrepareAndAtMostOnceConfirm(t *testing.T) {
	t.Parallel()
	var posts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/panel/":
			fmt.Fprint(w, authenticatedHTML(`<a href="/panel/addons">حجم اضافه</a>`))
		case r.Method == http.MethodGet && r.URL.Path == "/panel/addons":
			fmt.Fprint(w, authenticatedHTML(`
				<h1>حجم اضافه</h1>
				<form action="/panel/order/csrf-9" method="POST">
					<input type="hidden" name="csrf" value="nonce-abc">
					<input type="hidden" name="offer_id" value="pkg10">
					<div>بسته ۱۰ گیگابایت - ۲۰۰٬۰۰۰ ریال</div>
					<button type="submit" name="action" value="buy">خرید</button>
				</form>`))
		case r.Method == http.MethodPost && r.URL.Path == "/panel/order/csrf-9":
			posts.Add(1)
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			want := url.Values{"csrf": {"nonce-abc"}, "offer_id": {"pkg10"}, "action": {"buy"}}
			if r.PostForm.Encode() != want.Encode() {
				http.Error(w, "wrong observed form", http.StatusBadRequest)
				return
			}
			fmt.Fprint(w, authenticatedHTML(`<div class="success" data-order-id="ORD-123">سفارش شما با موفقیت انجام شد</div>`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client := newTestClient(t, server, fixedSolver("12345"))
	markLegacyClientAuthenticated(t, client)

	addons, err := client.ListAddons(context.Background())
	if err != nil {
		t.Fatalf("ListAddons: %v", err)
	}
	if posts.Load() != 0 {
		t.Fatalf("ListAddons submitted %d purchases", posts.Load())
	}
	if len(addons) != 1 || addons[0].ID != "pkg10" || addons[0].Volume != "۱۰ گیگابایت" ||
		addons[0].Amount != "۲۰۰٬۰۰۰" || addons[0].Currency != "ریال" {
		t.Fatalf("unexpected addons: %+v", addons)
	}

	quote, err := client.PreparePurchase(context.Background(), "pkg10")
	if err != nil {
		t.Fatalf("PreparePurchase: %v", err)
	}
	if posts.Load() != 0 {
		t.Fatalf("PreparePurchase submitted %d purchases", posts.Load())
	}
	if quote.ConfirmationDigest == "" || quote.Offer.ID != "pkg10" || quote.Site != tci.SiteInternet {
		t.Fatalf("unexpected quote: %+v", quote)
	}
	if _, err := client.ConfirmPurchase(context.Background(), quote, "not-the-digest"); !errors.Is(err, tci.ErrPurchaseConfirmationRequired) {
		t.Fatalf("wrong confirmation error = %v", err)
	}
	if posts.Load() != 0 {
		t.Fatal("wrong confirmation submitted a purchase")
	}

	receipt, err := client.ConfirmPurchase(context.Background(), quote, quote.ConfirmationDigest)
	if err != nil {
		t.Fatalf("ConfirmPurchase: %v", err)
	}
	if posts.Load() != 1 || receipt.OrderID != "ORD-123" || receipt.Site != tci.SiteInternet {
		t.Fatalf("receipt = %+v, posts = %d", receipt, posts.Load())
	}
	if _, err := client.ConfirmPurchase(context.Background(), quote, quote.ConfirmationDigest); !errors.Is(err, tci.ErrPurchaseConfirmationRequired) {
		t.Fatalf("reused confirmation error = %v", err)
	}
	if posts.Load() != 1 {
		t.Fatalf("reused confirmation caused %d posts", posts.Load())
	}
}

func TestPreparePurchaseFailsClosedForGETForm(t *testing.T) {
	t.Parallel()
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/panel/" {
			fmt.Fprint(w, authenticatedHTML(`<h1>حجم اضافه</h1><form action="/panel/order" method="GET"><input type="hidden" name="offer_id" value="unsafe"><span>۵ گیگابایت</span><button>خرید</button></form>`))
			return
		}
		requests.Add(1)
		http.NotFound(w, r)
	}))
	defer server.Close()
	client := newTestClient(t, server, fixedSolver("12345"))
	markLegacyClientAuthenticated(t, client)
	quote, err := client.PreparePurchase(context.Background(), "unsafe")
	if !errors.Is(err, tci.ErrUnsupported) {
		t.Fatalf("PreparePurchase quote=%+v error=%v, want ErrUnsupported", quote, err)
	}
	if requests.Load() != 0 {
		t.Fatalf("unsafe form caused %d requests", requests.Load())
	}
}

func TestPurchaseRedirectCannotReplayPOST(t *testing.T) {
	t.Parallel()
	var posts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/panel/":
			fmt.Fprint(w, authenticatedHTML(`<h1>حجم اضافه</h1><form action="/panel/order" method="POST"><input type="hidden" name="offer_id" value="once"><span>۱ گیگابایت - ۱۰۰٬۰۰۰ ریال</span><button>خرید</button></form>`))
		case r.Method == http.MethodPost && r.URL.Path == "/panel/order":
			posts.Add(1)
			http.Redirect(w, r, "/panel/order-replayed", http.StatusTemporaryRedirect)
		case r.Method == http.MethodPost && r.URL.Path == "/panel/order-replayed":
			posts.Add(1)
			fmt.Fprint(w, authenticatedHTML("replayed"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client := newTestClient(t, server, fixedSolver("12345"))
	markLegacyClientAuthenticated(t, client)
	quote, err := client.PreparePurchase(context.Background(), "once")
	if err != nil {
		t.Fatalf("PreparePurchase: %v", err)
	}
	_, err = client.ConfirmPurchase(context.Background(), quote, quote.ConfirmationDigest)
	if !errors.Is(err, tci.ErrPurchaseAmbiguous) || !errors.Is(err, tci.ErrProtocolChanged) {
		t.Fatalf("ConfirmPurchase error = %v, want ambiguous protocol error", err)
	}
	if posts.Load() != 1 {
		t.Fatalf("purchase POST was sent %d times, want exactly once", posts.Load())
	}
}

func TestPersianQuantitySeparators(t *testing.T) {
	t.Parallel()
	bytes, known, err := quantityBytes("۱٬۰۲۴", "مگابایت")
	if err != nil || !known || bytes != 1<<30 {
		t.Fatalf("quantityBytes = (%d, %t, %v), want 1 GiB", bytes, known, err)
	}
}

func TestUsagePreservesUnlimitedAsUnknownBytes(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, authenticatedHTML(`<h5>میزان ترافیک رزرو شما: نامحدود</h5>`))
	}))
	defer server.Close()
	client := newTestClient(t, server, fixedSolver("12345"))
	markLegacyClientAuthenticated(t, client)
	usage, err := client.Usage(context.Background())
	if err != nil || usage.Display != "نامحدود" || usage.BytesKnown || usage.Bytes != 0 {
		t.Fatalf("Usage = %+v, %v", usage, err)
	}
}
