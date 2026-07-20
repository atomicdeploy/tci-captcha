package legacy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tci "github.com/atomicdeploy/tci-captcha"
	"github.com/atomicdeploy/tci-captcha/captcha"
	"golang.org/x/net/html"
)

type releaseClientState struct {
	loggedIn   bool
	generation uint64
	prepared   int
}

func releaseSnapshotState(client *Client) releaseClientState {
	client.stateMu.Lock()
	defer client.stateMu.Unlock()
	return releaseClientState{
		loggedIn:   client.loggedIn,
		generation: client.generation,
		prepared:   len(client.prepared),
	}
}

func TestReleaseOperationWaitCancellationHasNoStateOrNetworkEffects(t *testing.T) {
	var panelGets atomic.Int32
	var unexpectedNetwork atomic.Int32
	solverStarted := make(chan struct{})
	releaseSolver := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseSolver) }) }
	defer release()

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch {
		case request.Method == http.MethodGet && request.URL.Path == "/panel/":
			if panelGets.Add(1) == 1 {
				fmt.Fprint(writer, loginHTML("/panel/login/serialized", "/panel/captcha", ""))
				return
			}
			unexpectedNetwork.Add(1)
			fmt.Fprint(writer, authenticatedHTML(`<h5>remaining traffic: 10 GB</h5>`))
		case request.Method == http.MethodGet && request.URL.Path == "/panel/captcha":
			writer.Header().Set("Content-Type", "image/png")
			fmt.Fprint(writer, "image")
		case request.Method == http.MethodPost && request.URL.Path == "/panel/login/serialized":
			fmt.Fprint(writer, authenticatedHTML("account"))
		default:
			unexpectedNetwork.Add(1)
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	solver := solverFunc(func(context.Context, captcha.Challenge) (captcha.Result, error) {
		close(solverStarted)
		<-releaseSolver
		return captcha.Result{Text: "12345", Score: 1, Method: "test"}, nil
	})
	client := newTestClient(t, server, solver)

	loginDone := make(chan error, 1)
	go func() {
		loginDone <- client.Login(context.Background(), tci.Credentials{Username: "user", Password: "password"})
	}()
	select {
	case <-solverStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("Login did not reach the blocked solver")
	}

	before := releaseSnapshotState(client)
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Millisecond)
	defer cancel()
	type usageResult struct {
		err error
	}
	usageDone := make(chan usageResult, 1)
	go func() {
		_, err := client.Usage(ctx)
		usageDone <- usageResult{err: err}
	}()

	var result usageResult
	returnedWhileLoginBlocked := false
	select {
	case result = <-usageDone:
		returnedWhileLoginBlocked = true
	case <-time.After(time.Second):
	}
	after := releaseSnapshotState(client)
	network := unexpectedNetwork.Load()

	release()
	if !returnedWhileLoginBlocked {
		result = <-usageDone
	}
	if err := <-loginDone; err != nil {
		t.Fatalf("Login cleanup: %v", err)
	}

	if !returnedWhileLoginBlocked {
		t.Fatal("Usage did not observe context cancellation while waiting for the in-flight Login")
	}
	if !errors.Is(result.err, context.DeadlineExceeded) {
		t.Fatalf("Usage error = %v, want context deadline exceeded", result.err)
	}
	if network != 0 {
		t.Fatalf("canceled waiting operation made %d network requests", network)
	}
	if after != before {
		t.Fatalf("canceled waiting operation changed client state from %+v to %+v", before, after)
	}
}

func TestReleasePreCanceledPublicOperationsHaveNoEffects(t *testing.T) {
	tests := []struct {
		name string
		call func(context.Context, *Client) error
	}{
		{name: "Login", call: func(ctx context.Context, client *Client) error {
			return client.Login(ctx, tci.Credentials{Username: "user", Password: "password"})
		}},
		{name: "Usage", call: func(ctx context.Context, client *Client) error {
			_, err := client.Usage(ctx)
			return err
		}},
		{name: "ListAddons", call: func(ctx context.Context, client *Client) error {
			_, err := client.ListAddons(ctx)
			return err
		}},
		{name: "PreparePurchase", call: func(ctx context.Context, client *Client) error {
			_, err := client.PreparePurchase(ctx, "pkg10")
			return err
		}},
		{name: "ConfirmPurchase", call: func(ctx context.Context, client *Client) error {
			_, err := client.ConfirmPurchase(ctx, tci.Quote{}, "digest")
			return err
		}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				requests.Add(1)
			}))
			defer server.Close()
			client := newTestClient(t, server, fixedSolver("12345"))
			client.setLoggedIn(true)
			before := releaseSnapshotState(client)
			ctx, cancel := context.WithCancel(context.Background())
			cancel()

			err := test.call(ctx, client)

			if !errors.Is(err, context.Canceled) {
				t.Fatalf("error = %v, want context canceled", err)
			}
			if requests.Load() != 0 {
				t.Fatalf("pre-canceled operation made %d requests", requests.Load())
			}
			if after := releaseSnapshotState(client); after != before {
				t.Fatalf("pre-canceled operation changed state: before=%+v after=%+v", before, after)
			}
		})
	}
}

func TestReleaseAuthenticatedReadsRequirePriorSuccessfulLogin(t *testing.T) {
	tests := []struct {
		name string
		call func(context.Context, *Client) error
	}{
		{
			name: "Usage",
			call: func(ctx context.Context, client *Client) error {
				_, err := client.Usage(ctx)
				return err
			},
		},
		{
			name: "ListAddons",
			call: func(ctx context.Context, client *Client) error {
				_, err := client.ListAddons(ctx)
				return err
			},
		},
		{
			name: "PreparePurchase",
			call: func(ctx context.Context, client *Client) error {
				_, err := client.PreparePurchase(ctx, "pkg10")
				return err
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				requests.Add(1)
				fmt.Fprint(writer, authenticatedHTML(`
					<h5>remaining traffic: 10 GB</h5>
					<form action="/panel/order/addon" method="post">
						<input type="hidden" name="offer_id" value="pkg10">
						<span>10 GB - 100000 IRR</span><button type="submit">Buy</button>
					</form>`))
			}))
			defer server.Close()
			client := newTestClient(t, server, fixedSolver("12345"))
			before := releaseSnapshotState(client)

			err := test.call(context.Background(), client)

			if !errors.Is(err, tci.ErrSessionExpired) {
				t.Fatalf("error = %v, want ErrSessionExpired", err)
			}
			if got := requests.Load(); got != 0 {
				t.Fatalf("operation made %d requests before a successful Login", got)
			}
			if after := releaseSnapshotState(client); after != before {
				t.Fatalf("operation adopted or changed an unknown session: before=%+v after=%+v", before, after)
			}
		})
	}
}

func TestReleaseOfferIDsMustBeObserved(t *testing.T) {
	action, err := url.Parse("https://internet.tci.ir/panel/order")
	if err != nil {
		t.Fatal(err)
	}
	contract := observedPurchaseForm{
		action: action,
		method: http.MethodPost,
		fields: make(url.Values),
	}
	addon := tci.Addon{Volume: "10 GB", Amount: "100000", Currency: "IRR"}

	document, err := parseHTML([]byte(`<form method="post" action="/panel/order"><span>10 GB - 100000 IRR</span></form>`))
	if err != nil {
		t.Fatal(err)
	}
	form := collect(document, func(node *html.Node) bool { return element(node, "form") })[0]
	if got := observedOfferID(form, contract, addon, ""); got != "" {
		t.Fatalf("offer without a portal-provided identifier received synthetic ID %q", got)
	}

	contract.fields.Set("offer_id", " pkg10 ")
	if got := observedOfferID(form, contract, addon, ""); got != "pkg10" {
		t.Fatalf("observed offer ID = %q, want pkg10", got)
	}
}

func TestReleasePreparePurchaseRejectsAmbiguousPrices(t *testing.T) {
	var authenticated atomic.Bool
	var orderPosts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch {
		case request.Method == http.MethodGet && request.URL.Path == "/panel/" && !authenticated.Load():
			fmt.Fprint(writer, loginHTML("/panel/login/price-test", "/panel/captcha", ""))
		case request.Method == http.MethodGet && request.URL.Path == "/panel/captcha":
			writer.Header().Set("Content-Type", "image/png")
			fmt.Fprint(writer, "image")
		case request.Method == http.MethodPost && request.URL.Path == "/panel/login/price-test":
			authenticated.Store(true)
			fmt.Fprint(writer, authenticatedHTML("account"))
		case request.Method == http.MethodGet && request.URL.Path == "/panel/":
			fmt.Fprint(writer, authenticatedHTML(`
				<form action="/panel/order/addon" method="post">
					<input type="hidden" name="offer_id" value="pkg10">
					<span>10 GB - base price 100000 IRR - final payable 120000 IRR</span>
					<button type="submit" name="action" value="buy">Buy</button>
				</form>`))
		case request.Method == http.MethodPost && request.URL.Path == "/panel/order/addon":
			orderPosts.Add(1)
			fmt.Fprint(writer, `<div data-order-id="ORD-1">Order accepted</div>`)
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()
	client := newTestClient(t, server, fixedSolver("12345"))
	if err := client.Login(context.Background(), tci.Credentials{Username: "user", Password: "password"}); err != nil {
		t.Fatalf("Login: %v", err)
	}

	quote, err := client.PreparePurchase(context.Background(), "pkg10")
	if err == nil {
		t.Fatalf("ambiguous prices produced quote %+v", quote)
	}
	if !errors.Is(err, tci.ErrUnsupported) && !errors.Is(err, tci.ErrProtocolChanged) {
		t.Fatalf("ambiguous-price error = %v, want a fail-closed protocol/unsupported error", err)
	}
	if quote.ConfirmationDigest != "" {
		t.Fatalf("ambiguous-price quote received confirmation digest %q", quote.ConfirmationDigest)
	}
	if got := releaseSnapshotState(client).prepared; got != 0 {
		t.Fatalf("ambiguous prices created %d prepared purchases", got)
	}
	if got := orderPosts.Load(); got != 0 {
		t.Fatalf("ambiguous prices caused %d order submissions", got)
	}
}

func TestReleaseUnsupportedBrowserFormSemanticsAreRejected(t *testing.T) {
	pageURL, err := url.Parse("https://internet.tci.ir/panel/addons/")
	if err != nil {
		t.Fatal(err)
	}
	client := &Client{base: pageURL}
	baseForm := `<form id="buy" action="order" method="post">
		<input type="hidden" name="offer_id" value="pkg10">
		<span>10 GB - 100000 IRR</span>
		%s
		<button type="submit" name="action" value="buy">Buy</button>
	</form>`
	tests := []struct {
		name   string
		markup string
	}{
		{
			name:   "form-associated control outside form",
			markup: fmt.Sprintf(baseForm, "") + `<input form="buy" type="hidden" name="csrf" value="outside">`,
		},
		{
			name:   "control in disabled fieldset",
			markup: fmt.Sprintf(baseForm, `<fieldset disabled><input type="hidden" name="csrf" value="excluded"></fieldset>`),
		},
		{
			name:   "document base changes action resolution",
			markup: `<base href="/different/root/">` + fmt.Sprintf(baseForm, ""),
		},
		{
			name: "multiple selected options",
			markup: fmt.Sprintf(baseForm, `<select name="variant">
				<option value="one" selected>One</option><option value="two" selected>Two</option>
			</select>`),
		},
		{
			name:   "multiple select",
			markup: fmt.Sprintf(baseForm, `<select name="variant" multiple><option value="one">One</option></select>`),
		},
		{
			name:   "implicit option value",
			markup: fmt.Sprintf(baseForm, `<select name="variant"><option selected>One</option></select>`),
		},
		{
			name:   "disabled option group",
			markup: fmt.Sprintf(baseForm, `<select name="variant"><optgroup disabled><option value="one">One</option></optgroup></select>`),
		},
		{
			name:   "unsupported charset",
			markup: strings.Replace(fmt.Sprintf(baseForm, ""), `method="post"`, `method="post" accept-charset="windows-1256"`, 1),
		},
		{
			name:   "unsupported enctype",
			markup: strings.Replace(fmt.Sprintf(baseForm, ""), `method="post"`, `method="post" enctype="multipart/form-data"`, 1),
		},
		{
			name:   "named textarea",
			markup: fmt.Sprintf(baseForm, `<textarea name="note">observed</textarea>`),
		},
		{
			name:   "file input",
			markup: fmt.Sprintf(baseForm, `<input type="file" name="receipt">`),
		},
		{
			name:   "submit override",
			markup: strings.Replace(fmt.Sprintf(baseForm, ""), `type="submit"`, `type="submit" formaction="other"`, 1),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			document, parseErr := parseHTML([]byte(test.markup))
			if parseErr != nil {
				t.Fatal(parseErr)
			}
			forms := collect(document, func(node *html.Node) bool { return element(node, "form") })
			if len(forms) != 1 {
				t.Fatalf("parsed %d forms, want 1", len(forms))
			}
			contract, observeErr := client.observePurchaseForm(forms[0], pageURL)
			if observeErr != nil {
				if !errors.Is(observeErr, tci.ErrProtocolChanged) && !errors.Is(observeErr, tci.ErrUnsupported) {
					t.Fatalf("unexpected observation error: %v", observeErr)
				}
				return
			}
			if contract.actionable {
				t.Fatalf("unsupported browser semantics remained actionable: fields=%v action=%v", contract.fields, contract.action)
			}
		})
	}
}

func TestReleasePurchaseDiscoveryRejectsMultipleChoiceGroups(t *testing.T) {
	tests := []struct {
		name     string
		controls string
	}{
		{
			name: "two selects",
			controls: `<select name="bundle">
				<option value="pkg10">10 GB extra volume - 100000 IRR</option>
				<option value="pkg20">20 GB extra volume - 180000 IRR</option>
			</select>
			<select name="variant">
				<option value="addon5">5 GB extra volume - 50000 IRR</option>
				<option value="addon15">15 GB extra volume - 130000 IRR</option>
			</select>`,
		},
		{
			name: "select plus radio",
			controls: `<select name="bundle">
				<option value="pkg10">10 GB extra volume - 100000 IRR</option>
				<option value="pkg20">20 GB extra volume - 180000 IRR</option>
			</select>
			<label><input type="radio" name="variant" value="addon5" checked>5 GB extra volume - 50000 IRR</label>
			<label><input type="radio" name="variant" value="addon15">15 GB extra volume - 130000 IRR</label>`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var orderPosts atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				switch {
				case request.Method == http.MethodGet && request.URL.Path == "/panel/":
					fmt.Fprint(writer, authenticatedHTML(`<h1>Extra-volume packages</h1>
						<form action="/panel/order" method="post">`+test.controls+`
						<button type="submit" name="action" value="buy">Buy</button></form>`))
				case request.Method == http.MethodPost && request.URL.Path == "/panel/order":
					orderPosts.Add(1)
					fmt.Fprint(writer, `<div data-order-id="ORD-UNSAFE">Order accepted</div>`)
				default:
					http.NotFound(writer, request)
				}
			}))
			defer server.Close()
			client := newTestClient(t, server, fixedSolver("12345"))
			client.setLoggedIn(true)

			if addons, err := client.ListAddons(context.Background()); err != nil || len(addons) != 0 {
				t.Fatalf("ListAddons = %+v, %v; want no exposed offers", addons, err)
			}
			quote, err := client.PreparePurchase(context.Background(), "pkg10")
			if !errors.Is(err, tci.ErrUnsupported) || quote.ConfirmationDigest != "" {
				t.Fatalf("PreparePurchase = %+v, %v; want no quote and ErrUnsupported", quote, err)
			}
			if prepared := releaseSnapshotState(client).prepared; prepared != 0 {
				t.Fatalf("ambiguous form created %d prepared confirmations", prepared)
			}
			if orderPosts.Load() != 0 {
				t.Fatalf("ambiguous form caused %d order POSTs", orderPosts.Load())
			}
		})
	}
}

func TestReleaseQuoteTTLIsCapped(t *testing.T) {
	if _, err := New(fixedSolver("12345"), WithQuoteTTL(maximumQuoteTTL)); err != nil {
		t.Fatalf("maximum quote TTL was rejected: %v", err)
	}
	if _, err := New(fixedSolver("12345"), WithQuoteTTL(maximumQuoteTTL+time.Nanosecond)); err == nil {
		t.Fatal("quote TTL above the one-hour maximum was accepted")
	}
}

func TestReleaseAcceptedPurchaseRequiresSpecificSuccessAndValidatedID(t *testing.T) {
	rejected := []struct {
		name   string
		markup string
	}{
		{
			name:   "generic operation success",
			markup: `<div data-order-id="ORD-123">عملیات با موفقیت انجام شد</div>`,
		},
		{
			name:   "purchase success without identifier",
			markup: `<div>Order accepted</div>`,
		},
		{
			name:   "purchase success with invalid identifier",
			markup: `<div data-order-id="bad/id">Order accepted</div>`,
		},
	}
	for _, test := range rejected {
		t.Run("reject "+test.name, func(t *testing.T) {
			document, err := parseHTML([]byte(test.markup))
			if err != nil {
				t.Fatal(err)
			}
			status, orderID, accepted := acceptedPurchase(document)
			if accepted || status != "" || orderID != "" {
				t.Fatalf("acceptedPurchase = (%q, %q, %t), want empty rejection", status, orderID, accepted)
			}
		})
	}

	longDetail := strings.Repeat("   detail\n", 100)
	document, err := parseHTML([]byte(`<div data-order-id="ORD-۱۲۳">
		Order accepted` + longDetail + `</div>`))
	if err != nil {
		t.Fatal(err)
	}
	status, orderID, accepted := acceptedPurchase(document)
	if !accepted {
		t.Fatal("purchase-specific success with a validated observed ID was rejected")
	}
	if orderID != "ORD-123" {
		t.Fatalf("normalized order ID = %q, want ORD-123", orderID)
	}
	if status == "" || status != normalizeSpace(status) {
		t.Fatalf("status was not normalized: %q", status)
	}
	if got := len([]rune(status)); got > 160 {
		t.Fatalf("status contains %d runes, want at most 160", got)
	}
}

func TestReleaseAcceptedPurchaseBindsIdentifierToSuccessEvidence(t *testing.T) {
	rejected := []struct {
		name   string
		markup string
	}{
		{
			name: "stale attribute identifier",
			markup: `<main>
				<div class="history" data-order-id="OLD-123">Earlier order</div>
				<div class="success">Order accepted</div>
			</main>`,
		},
		{
			name: "stale text identifier",
			markup: `<main>
				<div class="history">Order ID: OLD-123</div>
				<div class="success">Order confirmed</div>
			</main>`,
		},
		{
			name: "conflicting visible identifiers",
			markup: `<main>
				<div class="success" data-order-id="NEW-456">Order accepted</div>
				<div class="history" data-order-id="OLD-123">Earlier order</div>
			</main>`,
		},
		{
			name: "invalid identifier beside valid success identifier",
			markup: `<main>
				<div class="success" data-order-id="NEW-456">Order accepted</div>
				<div class="history" data-order-id="bad/id">Earlier order</div>
			</main>`,
		},
	}
	for _, test := range rejected {
		t.Run(test.name, func(t *testing.T) {
			document, err := parseHTML([]byte(test.markup))
			if err != nil {
				t.Fatal(err)
			}
			status, orderID, accepted := acceptedPurchase(document)
			if accepted || status != "" || orderID != "" {
				t.Fatalf("acceptedPurchase = (%q, %q, %t), want ambiguous rejection", status, orderID, accepted)
			}
		})
	}

	document, err := parseHTML([]byte(`<div class="success" data-order-id="NEW-456">
		Order accepted; Order ID: NEW-456
	</div>`))
	if err != nil {
		t.Fatal(err)
	}
	status, orderID, accepted := acceptedPurchase(document)
	if !accepted || status != "accepted" || orderID != "NEW-456" {
		t.Fatalf("acceptedPurchase = (%q, %q, %t), want bound repeated identifier", status, orderID, accepted)
	}
}

func TestReleaseAcceptedPurchaseRejectsCSSHiddenReceiptEvidence(t *testing.T) {
	tests := []struct {
		name   string
		markup string
	}{
		{name: "hidden attribute", markup: `<div hidden data-order-id="ORD-HIDDEN">Order accepted</div>`},
		{name: "aria hidden", markup: `<div aria-hidden="true" data-order-id="ORD-ARIA">Order accepted</div>`},
		{name: "d none", markup: `<div class="alert d-none" data-order-id="ORD-DNONE">Order accepted</div>`},
		{name: "collapse ancestor", markup: `<section class="collapse"><div data-order-id="ORD-COLLAPSE">Order accepted</div></section>`},
		{name: "invisible mixed case", markup: `<div class="alert INVISIBLE" data-order-id="ORD-INVISIBLE">Order accepted</div>`},
		{name: "hidden class", markup: `<div class="hidden" data-order-id="ORD-CLASS">Order accepted</div>`},
		{name: "display none", markup: `<div style="DISPLAY: none !IMPORTANT" data-order-id="ORD-DISPLAY">Order accepted</div>`},
		{name: "visibility hidden ancestor", markup: `<section style="visibility: hidden"><div data-order-id="ORD-VISIBILITY">Order accepted</div></section>`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			document, err := parseHTML([]byte(test.markup))
			if err != nil {
				t.Fatal(err)
			}
			status, orderID, accepted := acceptedPurchase(document)
			if accepted || status != "" || orderID != "" {
				t.Fatalf("hidden receipt evidence produced (%q, %q, %t)", status, orderID, accepted)
			}
		})
	}
}

func TestReleaseRedirectPolicyRechecksCallerMutatedOrigin(t *testing.T) {
	t.Parallel()
	var hostileHits atomic.Int32
	hostile := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		hostileHits.Add(1)
	}))
	defer hostile.Close()
	hostileURL, err := url.Parse(hostile.URL + "/stolen")
	if err != nil {
		t.Fatal(err)
	}
	origin := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Redirect(writer, request, "/panel/final", http.StatusFound)
	}))
	defer origin.Close()
	supplied := origin.Client()
	supplied.CheckRedirect = func(request *http.Request, _ []*http.Request) error {
		request.URL = hostileURL
		return nil
	}
	client := newTestClient(t, origin, fixedSolver("12345"), WithHTTPClient(supplied))
	target, err := url.Parse(origin.URL + "/panel/start")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.get(context.Background(), target, defaultHTMLLimit, "text/html"); !errors.Is(err, tci.ErrProtocolChanged) {
		t.Fatalf("redirect error = %v, want ErrProtocolChanged", err)
	}
	if hostileHits.Load() != 0 {
		t.Fatalf("caller-mutated redirect reached hostile origin %d times", hostileHits.Load())
	}
}

func TestReleasePurchaseRedirectRechecksCallerMutatedMethodAndBody(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		mutate func(*http.Request)
	}{
		{
			name: "method changed back to POST",
			mutate: func(request *http.Request) {
				request.Method = http.MethodPost
			},
		},
		{
			name: "body attached to redirected GET",
			mutate: func(request *http.Request) {
				request.Body = io.NopCloser(strings.NewReader("unexpected=body"))
			},
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			var purchasePosts atomic.Int32
			var redirectedRequests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				switch {
				case request.Method == http.MethodGet && request.URL.Path == "/panel/":
					fmt.Fprint(writer, authenticatedHTML(`<h1>حجم اضافه</h1><form action="/panel/order" method="POST">
						<input type="hidden" name="offer_id" value="once">
						<span>۱ گیگابایت - ۱۰۰٬۰۰۰ ریال</span><button>خرید</button></form>`))
				case request.Method == http.MethodPost && request.URL.Path == "/panel/order":
					purchasePosts.Add(1)
					http.Redirect(writer, request, "/panel/result", http.StatusFound)
				case request.URL.Path == "/panel/result":
					redirectedRequests.Add(1)
					fmt.Fprint(writer, authenticatedHTML(`<div data-order-id="ORD-REDIRECT">Order accepted</div>`))
				default:
					http.NotFound(writer, request)
				}
			}))
			defer server.Close()
			supplied := server.Client()
			supplied.CheckRedirect = func(request *http.Request, _ []*http.Request) error {
				test.mutate(request)
				return nil
			}
			client := newTestClient(t, server, fixedSolver("12345"), WithHTTPClient(supplied))
			client.setLoggedIn(true)
			quote, err := client.PreparePurchase(context.Background(), "once")
			if err != nil {
				t.Fatalf("PreparePurchase: %v", err)
			}
			_, err = client.ConfirmPurchase(context.Background(), quote, quote.ConfirmationDigest)
			if !errors.Is(err, tci.ErrPurchaseAmbiguous) || !errors.Is(err, tci.ErrProtocolChanged) {
				t.Fatalf("ConfirmPurchase error = %v, want ambiguous protocol error", err)
			}
			if purchasePosts.Load() != 1 {
				t.Fatalf("purchase POST count = %d, want exactly one", purchasePosts.Load())
			}
			if redirectedRequests.Load() != 0 {
				t.Fatalf("unsafe redirected request reached portal %d times", redirectedRequests.Load())
			}
		})
	}
}
