package ftth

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

func (function solverFunc) Solve(ctx context.Context, challenge captcha.Challenge) (captcha.Result, error) {
	return function(ctx, challenge)
}

func customFTTHProfile() captcha.Profile {
	profile := captcha.FTTHProfile()
	profile.MinLength = 5
	profile.MaxLength = 7
	profile.Charset = "ABC123"
	profile.CasePolicy = captcha.CasePolicyExact
	profile.MinScore = 0.97
	return profile
}

func TestResponseLimitOptionHasAbsoluteCeiling(t *testing.T) {
	t.Parallel()
	for _, limits := range [][2]int64{
		{maximumResponseLimit + 1, 1},
		{1, maximumResponseLimit + 1},
	} {
		if _, err := New(testSolver(), WithResponseLimits(limits[0], limits[1])); err == nil {
			t.Fatalf("WithResponseLimits(%d, %d) succeeded above the absolute ceiling", limits[0], limits[1])
		}
	}
	if _, err := New(testSolver(), WithResponseLimits(maximumResponseLimit, maximumResponseLimit)); err != nil {
		t.Fatalf("WithResponseLimits at ceiling: %v", err)
	}
}

func TestQuoteTTLOptionHasOneHourCeiling(t *testing.T) {
	t.Parallel()
	for _, ttl := range []time.Duration{time.Nanosecond, maximumQuoteTTL} {
		client, err := New(testSolver(), WithQuoteTTL(ttl))
		if err != nil {
			t.Fatalf("WithQuoteTTL(%s): %v", ttl, err)
		}
		if client.quoteTTL != ttl {
			t.Fatalf("quote TTL = %s, want %s", client.quoteTTL, ttl)
		}
	}
	for _, ttl := range []time.Duration{0, -time.Nanosecond, maximumQuoteTTL + time.Nanosecond} {
		if _, err := New(testSolver(), WithQuoteTTL(ttl)); err == nil || !strings.Contains(err.Error(), "between 1ns and 1h0m0s") {
			t.Fatalf("WithQuoteTTL(%s) error = %v, want bounded-TTL error", ttl, err)
		}
	}
}

func TestCaptchaProfileOptionValidatesSiteAndCopiesValue(t *testing.T) {
	t.Parallel()
	for _, profile := range []captcha.Profile{{}, captcha.LegacyProfile()} {
		if _, err := New(testSolver(), WithCaptchaProfile(profile)); !errors.Is(err, captcha.ErrInvalidProfile) {
			t.Fatalf("WithCaptchaProfile(%+v) error = %v, want ErrInvalidProfile", profile, err)
		}
	}

	profile := customFTTHProfile()
	want := profile
	client, err := New(testSolver(), WithCaptchaProfile(profile))
	if err != nil {
		t.Fatalf("New with custom profile: %v", err)
	}
	profile.MinScore = 0
	if client.captchaProfile != want {
		t.Fatalf("stored profile = %+v, want immutable value %+v", client.captchaProfile, want)
	}

	defaultClient, err := New(testSolver())
	if err != nil {
		t.Fatalf("New with default profile: %v", err)
	}
	if defaultClient.captchaProfile != captcha.FTTHProfile() {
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
			profile := customFTTHProfile()
			test.mutate(&profile)
			if err := profile.Validate(); err != nil {
				t.Fatalf("malicious profile should be internally valid: %v", err)
			}
			if _, err := New(testSolver(), WithBaseURL(server.URL+"/login/"), WithCaptchaProfile(profile)); !errors.Is(err, captcha.ErrInvalidProfile) {
				t.Fatalf("New error = %v, want ErrInvalidProfile", err)
			}
		})
	}
	if requests.Load() != 0 {
		t.Fatalf("invalid profiles caused %d network requests", requests.Load())
	}
}

func TestLoginKeepsCookieCSRFCaptchaAffinity(t *testing.T) {
	t.Parallel()

	var mutex sync.Mutex
	requests := make([]string, 0, 4)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		mutex.Lock()
		requests = append(requests, request.Method+" "+request.URL.Path)
		mutex.Unlock()
		switch {
		case request.Method == http.MethodGet && request.URL.Path == "/login/":
			http.SetCookie(writer, &http.Cookie{Name: "PHPSESSID", Value: "same-session", Path: "/"})
			fmt.Fprint(writer, loginHTML("csrf-same-session"))
		case request.Method == http.MethodGet && request.URL.Path == "/login/securimage/securimage_show.php":
			requireCookie(t, request, "PHPSESSID", "same-session")
			writer.Header().Set("Content-Type", "image/png")
			writer.Write([]byte("not-a-real-image"))
		case request.Method == http.MethodPost && request.URL.Path == "/login/":
			requireCookie(t, request, "PHPSESSID", "same-session")
			if err := request.ParseForm(); err != nil {
				t.Errorf("ParseForm: %v", err)
			}
			if request.Form.Get("username") != "subscriber" || request.Form.Get("password") != "secret" {
				t.Errorf("credentials were not submitted through parsed fields")
			}
			if request.Form.Get("captchaCode") != "ABC123" {
				t.Errorf("captchaCode = %q", request.Form.Get("captchaCode"))
			}
			if request.Form.Get("csrfToken") != "csrf-same-session" {
				t.Errorf("csrfToken = %q", request.Form.Get("csrfToken"))
			}
			http.Redirect(writer, request, "/dashboard", http.StatusFound)
		case request.Method == http.MethodGet && request.URL.Path == "/dashboard":
			requireCookie(t, request, "PHPSESSID", "same-session")
			fmt.Fprint(writer, `<html><body><a href="/logout">خروج</a></body></html>`)
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	profile := customFTTHProfile()
	boundProfile := profile
	var solved atomic.Int32
	solver := solverFunc(func(_ context.Context, challenge captcha.Challenge) (captcha.Result, error) {
		solved.Add(1)
		if challenge.Site != tci.SiteFTTH || challenge.Profile != boundProfile || challenge.ProfileName != boundProfile.Name {
			t.Errorf("unexpected challenge profile: %+v", challenge)
		}
		if challenge.ContentType != "image/png" || string(challenge.Image) != "not-a-real-image" {
			t.Errorf("unexpected challenge payload")
		}
		return captcha.Result{Text: "ABC123", Score: 1, Method: "test"}, nil
	})
	client, err := New(solver, WithBaseURL(server.URL+"/login/"), WithCaptchaProfile(profile))
	if err != nil {
		t.Fatal(err)
	}
	profile.MinScore = 0
	if err := client.Login(context.Background(), tci.Credentials{Username: "subscriber", Password: "secret"}); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if solved.Load() != 1 {
		t.Fatalf("solver calls = %d, want 1", solved.Load())
	}
	mutex.Lock()
	defer mutex.Unlock()
	want := []string{"GET /login/", "GET /login/securimage/securimage_show.php", "POST /login/", "GET /dashboard"}
	if strings.Join(requests, "|") != strings.Join(want, "|") {
		t.Fatalf("requests = %v, want %v", requests, want)
	}
}

func TestInjectedHTTPClientCookiesAreIsolated(t *testing.T) {
	t.Parallel()
	var callerCookieSeen atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if _, err := request.Cookie("caller-only"); err == nil {
			callerCookieSeen.Store(true)
		}
		switch {
		case request.Method == http.MethodGet && request.URL.Path == "/login/":
			http.SetCookie(writer, &http.Cookie{Name: "PHPSESSID", Value: "private-session", Path: "/"})
			fmt.Fprint(writer, loginHTML("private-csrf"))
		case request.Method == http.MethodGet && request.URL.Path == "/login/securimage/securimage_show.php":
			requireCookie(t, request, "PHPSESSID", "private-session")
			writer.Header().Set("Content-Type", "image/png")
			writer.Write([]byte("image"))
		case request.Method == http.MethodPost && request.URL.Path == "/login/":
			requireCookie(t, request, "PHPSESSID", "private-session")
			http.Redirect(writer, request, "/dashboard", http.StatusFound)
		case request.Method == http.MethodGet && request.URL.Path == "/dashboard":
			requireCookie(t, request, "PHPSESSID", "private-session")
			fmt.Fprint(writer, `<a href="/logout">Logout</a>`)
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	baseURL, err := url.Parse(server.URL + "/login/")
	if err != nil {
		t.Fatal(err)
	}
	callerJar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	callerJar.SetCookies(baseURL, []*http.Cookie{{Name: "caller-only", Value: "keep", Path: "/"}})
	supplied := &http.Client{Jar: callerJar, Timeout: 11 * time.Second}
	client, err := New(testSolver(), WithBaseURL(baseURL.String()), WithHTTPClient(supplied))
	if err != nil {
		t.Fatal(err)
	}
	if client.http.Jar == callerJar || client.http.Jar == supplied.Jar {
		t.Fatal("FTTH client reused the caller's cookie jar")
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
	if len(privateCookies) != 1 || privateCookies[0].Name != "PHPSESSID" || privateCookies[0].Value != "private-session" {
		t.Fatalf("private session jar = %v", privateCookies)
	}
}

func TestLoginDoesNotSubmitLowConfidenceAnswer(t *testing.T) {
	t.Parallel()
	var posts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch {
		case request.Method == http.MethodGet && request.URL.Path == "/login/":
			fmt.Fprint(writer, loginHTML("csrf"))
		case request.Method == http.MethodGet && strings.Contains(request.URL.Path, "securimage"):
			writer.Header().Set("Content-Type", "image/png")
			writer.Write([]byte("image"))
		case request.Method == http.MethodPost:
			posts.Add(1)
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()
	profile := customFTTHProfile()
	solver := solverFunc(func(context.Context, captcha.Challenge) (captcha.Result, error) {
		return captcha.Result{Text: "ABC123", Score: 0.90, Method: "test"}, nil
	})
	client, err := New(solver, WithBaseURL(server.URL+"/login/"), WithCaptchaProfile(profile))
	if err != nil {
		t.Fatal(err)
	}
	err = client.Login(context.Background(), tci.Credentials{Username: "u", Password: "p"})
	if !errors.Is(err, tci.ErrLowConfidence) {
		t.Fatalf("Login error = %v, want ErrLowConfidence", err)
	}
	if posts.Load() != 0 {
		t.Fatalf("low-confidence answer was submitted %d times", posts.Load())
	}
}

func TestUsageParsesPersianDigitsAndExplicitUnits(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 7, 20, 12, 0, 0, 0, time.UTC)
	dashboard := `<html><body><a href="/logout">خروج</a><div id="traffic-usage">Used: 99 GB; حجم باقی مانده: ۱۲٫۵ GB</div></body></html>`
	client, closeServer := authenticatedTestClient(t, dashboard, nil, withClock(func() time.Time { return now }))
	defer closeServer()

	usage, err := client.Usage(context.Background())
	if err != nil {
		t.Fatalf("Usage: %v", err)
	}
	if usage.Site != tci.SiteFTTH || usage.Display != "۱۲٫۵ GB" || !usage.BytesKnown || usage.Bytes != int64(25)*(1<<30)/2 || !usage.ObservedAt.Equal(now) {
		t.Fatalf("unexpected usage: %+v", usage)
	}
}

func TestUsageDetectsExpiredSession(t *testing.T) {
	t.Parallel()
	dashboard := `<html><body><a href="/traffic">Remaining traffic</a><a href="/logout">Logout</a></body></html>`
	extra := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/traffic" {
			fmt.Fprint(writer, loginHTML("new-csrf"))
			return
		}
		http.NotFound(writer, request)
	})
	client, closeServer := authenticatedTestClient(t, dashboard, extra)
	defer closeServer()

	_, err := client.Usage(context.Background())
	if !errors.Is(err, tci.ErrSessionExpired) {
		t.Fatalf("Usage error = %v, want ErrSessionExpired", err)
	}
}

func TestResponseLimits(t *testing.T) {
	t.Parallel()

	t.Run("HTML", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(writer, strings.Repeat("x", 257))
		}))
		defer server.Close()
		client, err := New(testSolver(), WithBaseURL(server.URL+"/login/"), WithResponseLimits(256, 256))
		if err != nil {
			t.Fatal(err)
		}
		err = client.Login(context.Background(), tci.Credentials{Username: "u", Password: "p"})
		if !errors.Is(err, tci.ErrProtocolChanged) {
			t.Fatalf("Login error = %v, want ErrProtocolChanged", err)
		}
	})

	t.Run("image", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if strings.Contains(request.URL.Path, "securimage") {
				writer.Header().Set("Content-Type", "image/png")
				fmt.Fprint(writer, strings.Repeat("i", 129))
				return
			}
			fmt.Fprint(writer, loginHTML("csrf"))
		}))
		defer server.Close()
		client, err := New(testSolver(), WithBaseURL(server.URL+"/login/"), WithResponseLimits(2048, 128))
		if err != nil {
			t.Fatal(err)
		}
		err = client.Login(context.Background(), tci.Credentials{Username: "u", Password: "p"})
		if !errors.Is(err, tci.ErrProtocolChanged) {
			t.Fatalf("Login error = %v, want ErrProtocolChanged", err)
		}
	})
}

func TestRejectsCrossOriginRedirectBeforeFollowing(t *testing.T) {
	t.Parallel()
	var hostileHits atomic.Int32
	hostile := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		hostileHits.Add(1)
	}))
	defer hostile.Close()
	portal := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Redirect(writer, request, hostile.URL+"/steal", http.StatusFound)
	}))
	defer portal.Close()

	client, err := New(testSolver(), WithBaseURL(portal.URL+"/login/"))
	if err != nil {
		t.Fatal(err)
	}
	err = client.Login(context.Background(), tci.Credentials{Username: "u", Password: "p"})
	if !errors.Is(err, tci.ErrProtocolChanged) {
		t.Fatalf("Login error = %v, want ErrProtocolChanged", err)
	}
	if hostileHits.Load() != 0 {
		t.Fatalf("hostile redirect was followed %d times", hostileHits.Load())
	}
}

func TestPurchasePreparationIsDryRunAndConfirmationIsOneShot(t *testing.T) {
	t.Parallel()
	var orderPosts atomic.Int32
	dashboard := `<html><body>
		<a href="/logout">Logout</a>
		<form method="post" action="/orders">
			<h3>50 GB extra-volume package - 100,000 تومان</h3>
			<input type="hidden" name="csrfToken" value="order-csrf">
			<input type="hidden" name="offerId" value="p50">
			<button type="submit" name="operation" value="buy">خرید</button>
		</form>
	</body></html>`
	extra := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/orders" {
			http.NotFound(writer, request)
			return
		}
		orderPosts.Add(1)
		if request.Method != http.MethodPost {
			t.Errorf("order method = %s", request.Method)
		}
		if err := request.ParseForm(); err != nil {
			t.Errorf("ParseForm: %v", err)
		}
		if request.Form.Get("csrfToken") != "order-csrf" || request.Form.Get("offerId") != "p50" || request.Form.Get("operation") != "buy" {
			t.Errorf("unexpected order form: %v", request.Form)
		}
		fmt.Fprint(writer, `<html><body><div class="order-success" data-order-id="ORD-7">Order confirmed</div></body></html>`)
	})
	client, closeServer := authenticatedTestClient(t, dashboard, extra)
	defer closeServer()

	offers, err := client.ListAddons(context.Background())
	if err != nil {
		t.Fatalf("ListAddons: %v", err)
	}
	if len(offers) != 1 || offers[0].ID != "p50" || offers[0].Volume != "50 GB" || offers[0].Currency != "IRT" {
		t.Fatalf("unexpected offers: %+v", offers)
	}
	if orderPosts.Load() != 0 {
		t.Fatal("listing submitted an order")
	}
	quote, err := client.PreparePurchase(context.Background(), "p50")
	if err != nil {
		t.Fatalf("PreparePurchase: %v", err)
	}
	if orderPosts.Load() != 0 {
		t.Fatal("preparation submitted an order")
	}
	if _, err := client.ConfirmPurchase(context.Background(), quote, "wrong"); !errors.Is(err, tci.ErrPurchaseConfirmationRequired) {
		t.Fatalf("wrong confirmation error = %v", err)
	}
	if orderPosts.Load() != 0 {
		t.Fatal("wrong confirmation submitted an order")
	}
	receipt, err := client.ConfirmPurchase(context.Background(), quote, quote.ConfirmationDigest)
	if err != nil {
		t.Fatalf("ConfirmPurchase: %v", err)
	}
	if receipt.OrderID != "ORD-7" || receipt.Site != tci.SiteFTTH || orderPosts.Load() != 1 {
		t.Fatalf("unexpected receipt/call count: %+v, calls=%d", receipt, orderPosts.Load())
	}
	if _, err := client.ConfirmPurchase(context.Background(), quote, quote.ConfirmationDigest); !errors.Is(err, tci.ErrPurchaseConfirmationRequired) {
		t.Fatalf("replay error = %v", err)
	}
	if orderPosts.Load() != 1 {
		t.Fatal("quote replay submitted a second order")
	}
}

func TestNoObservedPostContractMeansNoOrderTraffic(t *testing.T) {
	t.Parallel()
	var buyHits atomic.Int32
	dashboard := `<html><body><a href="/logout">Logout</a><a href="/buy?offer=p50">Buy extra-volume package</a></body></html>`
	extra := http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		buyHits.Add(1)
		writer.WriteHeader(http.StatusTeapot)
	})
	client, closeServer := authenticatedTestClient(t, dashboard, extra)
	defer closeServer()

	_, err := client.PreparePurchase(context.Background(), "p50")
	if !errors.Is(err, tci.ErrUnsupported) {
		t.Fatalf("PreparePurchase error = %v, want ErrUnsupported", err)
	}
	if buyHits.Load() != 0 {
		t.Fatalf("unsafe buy URL was requested %d times", buyHits.Load())
	}
}

func TestReloginUsesFreshCookiesAndInvalidatesPreparedQuote(t *testing.T) {
	t.Parallel()
	var loginForms atomic.Int32
	var orderPosts atomic.Int32
	dashboard := `<html><body>
		<a href="/logout">Logout</a>
		<form method="post" action="/orders">
			<div>10 GB extra-volume package - 20,000 تومان</div>
			<input type="hidden" name="offerId" value="p10">
			<button type="submit" name="operation" value="buy">Buy</button>
		</form>
	</body></html>`
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch {
		case request.Method == http.MethodGet && request.URL.Path == "/login/":
			if cookie, err := request.Cookie("authenticated"); err == nil && cookie.Value == "yes" {
				// This models the real hazard: an old authenticated cookie turns
				// the login URL into a dashboard instead of a credential form.
				fmt.Fprint(writer, dashboard)
				return
			}
			sequence := loginForms.Add(1)
			http.SetCookie(writer, &http.Cookie{Name: "PHPSESSID", Value: fmt.Sprintf("pending-%d", sequence), Path: "/"})
			fmt.Fprint(writer, loginHTML(fmt.Sprintf("csrf-%d", sequence)))
		case request.Method == http.MethodGet && request.URL.Path == "/login/securimage/securimage_show.php":
			if _, err := request.Cookie("PHPSESSID"); err != nil {
				t.Errorf("CAPTCHA request lost pending session cookie: %v", err)
			}
			writer.Header().Set("Content-Type", "image/png")
			writer.Write([]byte("image"))
		case request.Method == http.MethodPost && request.URL.Path == "/login/":
			if err := request.ParseForm(); err != nil {
				t.Errorf("ParseForm: %v", err)
			}
			cookie, err := request.Cookie("PHPSESSID")
			if err != nil {
				t.Errorf("login POST lost pending session cookie: %v", err)
			} else {
				sequence := strings.TrimPrefix(cookie.Value, "pending-")
				if request.Form.Get("csrfToken") != "csrf-"+sequence {
					t.Errorf("stale CSRF/session pair: cookie=%q form=%v", cookie.Value, request.Form)
				}
			}
			http.SetCookie(writer, &http.Cookie{Name: "authenticated", Value: "yes", Path: "/"})
			http.Redirect(writer, request, "/dashboard", http.StatusFound)
		case request.Method == http.MethodGet && request.URL.Path == "/dashboard":
			if _, err := request.Cookie("authenticated"); err != nil {
				writer.WriteHeader(http.StatusUnauthorized)
				return
			}
			fmt.Fprint(writer, dashboard)
		case request.Method == http.MethodPost && request.URL.Path == "/orders":
			orderPosts.Add(1)
			fmt.Fprint(writer, `<div data-order-id="unexpected">Order confirmed</div>`)
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	client, err := New(testSolver(), WithBaseURL(server.URL+"/login/"))
	if err != nil {
		t.Fatal(err)
	}
	credentials := tci.Credentials{Username: "subscriber", Password: "password"}
	if err := client.Login(context.Background(), credentials); err != nil {
		t.Fatalf("first Login: %v", err)
	}
	if _, err := client.ListAddons(context.Background()); err != nil {
		t.Fatalf("ListAddons: %v", err)
	}
	quote, err := client.PreparePurchase(context.Background(), "p10")
	if err != nil {
		t.Fatalf("PreparePurchase: %v", err)
	}
	if err := client.Login(context.Background(), credentials); err != nil {
		t.Fatalf("second Login: %v", err)
	}
	if loginForms.Load() != 2 {
		t.Fatalf("credential forms served = %d, want 2 fresh sessions", loginForms.Load())
	}
	if offers := client.snapshot().offers; len(offers) != 0 {
		t.Fatalf("re-login retained %d stale offer contracts", len(offers))
	}
	if _, err := client.ConfirmPurchase(context.Background(), quote, quote.ConfirmationDigest); !errors.Is(err, tci.ErrPurchaseConfirmationRequired) {
		t.Fatalf("old quote confirmation error = %v, want ErrPurchaseConfirmationRequired", err)
	}
	if orderPosts.Load() != 0 {
		t.Fatalf("stale quote submitted %d orders", orderPosts.Load())
	}
}

func authenticatedTestClient(t *testing.T, dashboard string, extra http.Handler, options ...Option) (*Client, func()) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/login/", func(writer http.ResponseWriter, request *http.Request) {
		switch request.Method {
		case http.MethodGet:
			http.SetCookie(writer, &http.Cookie{Name: "PHPSESSID", Value: "test-session", Path: "/"})
			fmt.Fprint(writer, loginHTML("login-csrf"))
		case http.MethodPost:
			if err := request.ParseForm(); err != nil {
				t.Errorf("ParseForm: %v", err)
			}
			if request.Form.Get("csrfToken") != "login-csrf" || request.Form.Get("captchaCode") != "abc123" {
				t.Errorf("unexpected login form: %v", request.Form)
			}
			http.Redirect(writer, request, "/dashboard", http.StatusFound)
		default:
			writer.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
	mux.HandleFunc("/login/securimage/securimage_show.php", func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "image/png")
		writer.Write([]byte("image"))
	})
	mux.HandleFunc("/dashboard", func(writer http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(writer, dashboard)
	})
	if extra != nil {
		mux.Handle("/", extra)
	}
	server := httptest.NewServer(mux)
	allOptions := append([]Option{WithBaseURL(server.URL + "/login/")}, options...)
	client, err := New(testSolver(), allOptions...)
	if err != nil {
		server.Close()
		t.Fatal(err)
	}
	if err := client.Login(context.Background(), tci.Credentials{Username: "user", Password: "password"}); err != nil {
		server.Close()
		t.Fatalf("Login: %v", err)
	}
	return client, server.Close
}

func testSolver() captcha.Solver {
	return solverFunc(func(context.Context, captcha.Challenge) (captcha.Result, error) {
		return captcha.Result{Text: "ABC123", Score: 1, Method: "test"}, nil
	})
}

func loginHTML(csrf string) string {
	return `<html><body><form method="post" action="#">
		<input type="text" name="username">
		<input type="password" name="password">
		<input type="text" name="captchaCode" id="captchaCode">
		<input type="hidden" name="csrfToken" id="csrfToken" value="` + csrf + `">
		<img id="captcha" class="cssCaptcha" src="securimage/securimage_show.php">
		<button type="submit">Login</button>
	</form></body></html>`
}

func requireCookie(t *testing.T, request *http.Request, name, value string) {
	t.Helper()
	cookie, err := request.Cookie(name)
	if err != nil || cookie.Value != value {
		t.Errorf("cookie %s = %v, %v", name, cookie, err)
	}
}

func TestBaseURLRejectsNonLoopbackHTTP(t *testing.T) {
	t.Parallel()
	if _, err := New(testSolver(), WithBaseURL("http://example.com/login/")); err == nil {
		t.Fatal("New accepted a non-loopback HTTP URL")
	}
}
