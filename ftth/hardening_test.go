package ftth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	tci "github.com/atomicdeploy/tci-captcha"
	"github.com/atomicdeploy/tci-captcha/captcha"
	"golang.org/x/net/html"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (function roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return function(request)
}

type markedTransportError struct {
	message string
	cause   error
}

func (transportError *markedTransportError) Error() string {
	return transportError.message
}

func (transportError *markedTransportError) Unwrap() error {
	return transportError.cause
}

func (*markedTransportError) Timeout() bool {
	return true
}

func (*markedTransportError) Temporary() bool {
	return true
}

func TestTransportErrorsRedactCompleteURLAndPreserveChain(t *testing.T) {
	const pathToken = "opaque-action-token"
	const queryToken = "csrf-query-secret"
	sentinel := errors.New("transport sentinel")
	supplied := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		return nil, &markedTransportError{
			message: request.URL.String() + "?csrf=" + queryToken,
			cause:   sentinel,
		}
	})}
	client, err := New(testSolver(),
		WithBaseURL("https://example.test/login/"+pathToken+"/"),
		WithHTTPClient(supplied),
	)
	if err != nil {
		t.Fatal(err)
	}
	err = client.Login(context.Background(), tci.Credentials{Username: "user", Password: "password"})
	if err == nil {
		t.Fatal("Login unexpectedly succeeded")
	}
	if strings.Contains(err.Error(), pathToken) || strings.Contains(err.Error(), queryToken) || strings.Contains(err.Error(), "example.test") {
		t.Fatalf("public error leaked request URL: %q", err)
	}
	if !errors.Is(err, sentinel) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error chain lost sentinel/timeout classification: %v", err)
	}
	var typed *markedTransportError
	if !errors.As(err, &typed) || typed.cause != sentinel {
		t.Fatalf("error chain lost typed transport cause: %v", err)
	}
	var requestError *url.Error
	if !errors.As(err, &requestError) {
		t.Fatalf("error chain lost url.Error: %v", err)
	}
	if requestError.URL != "<redacted>" || strings.Contains(requestError.Error(), pathToken) || strings.Contains(requestError.Error(), queryToken) {
		t.Fatalf("url.Error was not redacted: %#v", requestError)
	}
}

func TestCallerRedirectMutationIsRevalidated(t *testing.T) {
	const redirectToken = "redirect-action-token"
	var hostileHits atomic.Int32
	hostile := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		hostileHits.Add(1)
	}))
	defer hostile.Close()
	portal := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Redirect(writer, request, "/safe", http.StatusFound)
	}))
	defer portal.Close()
	supplied := &http.Client{CheckRedirect: func(request *http.Request, _ []*http.Request) error {
		mutated, err := url.Parse(hostile.URL + "/steal?token=" + redirectToken)
		if err != nil {
			return err
		}
		request.URL = mutated
		return nil
	}}
	client, err := New(testSolver(), WithBaseURL(portal.URL+"/login/"), WithHTTPClient(supplied))
	if err != nil {
		t.Fatal(err)
	}
	err = client.Login(context.Background(), tci.Credentials{Username: "user", Password: "password"})
	if !errors.Is(err, tci.ErrProtocolChanged) {
		t.Fatalf("Login error = %v, want ErrProtocolChanged", err)
	}
	if hostileHits.Load() != 0 {
		t.Fatalf("mutated cross-origin redirect was followed %d times", hostileHits.Load())
	}
	if strings.Contains(err.Error(), redirectToken) || strings.Contains(err.Error(), hostile.URL) {
		t.Fatalf("redirect error leaked mutated URL: %q", err)
	}
}

func TestLoginAndUsageCannotInterleave(t *testing.T) {
	solverEntered := make(chan struct{})
	releaseSolver := make(chan struct{})
	var usageHits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch {
		case request.Method == http.MethodGet && request.URL.Path == "/login/":
			fmt.Fprint(writer, loginHTML("csrf"))
		case request.Method == http.MethodGet && request.URL.Path == "/login/securimage/securimage_show.php":
			writer.Header().Set("Content-Type", "image/png")
			writer.Write([]byte("image"))
		case request.Method == http.MethodPost && request.URL.Path == "/login/":
			http.Redirect(writer, request, "/dashboard", http.StatusFound)
		case request.Method == http.MethodGet && request.URL.Path == "/dashboard":
			fmt.Fprint(writer, `<a href="/logout">Logout</a><a href="/usage">Usage</a>`)
		case request.Method == http.MethodGet && request.URL.Path == "/usage":
			usageHits.Add(1)
			fmt.Fprint(writer, `<div>Remaining traffic: 2 GB</div>`)
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()
	solver := solverFunc(func(context.Context, captcha.Challenge) (captcha.Result, error) {
		close(solverEntered)
		<-releaseSolver
		return captcha.Result{Text: "abc123", Score: 1, Method: "test"}, nil
	})
	client, err := New(solver, WithBaseURL(server.URL+"/login/"))
	if err != nil {
		t.Fatal(err)
	}

	loginDone := make(chan error, 1)
	go func() {
		loginDone <- client.Login(context.Background(), tci.Credentials{Username: "user", Password: "password"})
	}()
	select {
	case <-solverEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("login did not reach the CAPTCHA solver")
	}
	usageDone := make(chan error, 1)
	go func() {
		_, usageErr := client.Usage(context.Background())
		usageDone <- usageErr
	}()
	select {
	case usageErr := <-usageDone:
		t.Fatalf("Usage completed during Login: %v", usageErr)
	case <-time.After(75 * time.Millisecond):
	}
	if usageHits.Load() != 0 {
		t.Fatal("Usage reached the portal during Login")
	}
	close(releaseSolver)
	if err := <-loginDone; err != nil {
		t.Fatalf("Login: %v", err)
	}
	if err := <-usageDone; err != nil {
		t.Fatalf("Usage after Login: %v", err)
	}
	if usageHits.Load() != 1 {
		t.Fatalf("usage requests = %d, want 1", usageHits.Load())
	}
}

func TestCanceledLoginPreservesAuthenticatedSession(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		requests.Add(1)
	}))
	defer server.Close()
	client, err := New(testSolver(), WithBaseURL(server.URL+"/login/"))
	if err != nil {
		t.Fatal(err)
	}
	pageURL, err := url.Parse(server.URL + "/dashboard")
	if err != nil {
		t.Fatal(err)
	}
	client.replaceState(true, pageURL, []byte(`<a href="/logout">Logout</a>`))
	client.http.Jar.SetCookies(client.baseURL, []*http.Cookie{{Name: "session", Value: "preserve", Path: "/"}})
	before := client.snapshot()

	for attempt := 0; attempt < 64; attempt++ {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		err := client.Login(ctx, tci.Credentials{Username: "user", Password: "password"})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Login error = %v, want context.Canceled", err)
		}
	}
	after := client.snapshot()
	if after.generation != before.generation || !after.authenticated || after.pageURL.String() != before.pageURL.String() || string(after.pageHTML) != string(before.pageHTML) {
		t.Fatalf("canceled Login changed session: before=%+v after=%+v", before, after)
	}
	cookies := client.http.Jar.Cookies(client.baseURL)
	if len(cookies) != 1 || cookies[0].Name != "session" || cookies[0].Value != "preserve" {
		t.Fatalf("canceled Login changed cookies: %v", cookies)
	}
	if requests.Load() != 0 {
		t.Fatalf("canceled Login made %d requests", requests.Load())
	}
}

func TestConfirmPurchaseAndUsageCannotInterleave(t *testing.T) {
	orderEntered := make(chan struct{})
	releaseOrder := make(chan struct{})
	var usageHits atomic.Int32
	dashboard := `<a href="/logout">Logout</a><a href="/usage">Usage</a>
		<form method="post" action="/orders"><div>50 GB extra-volume package - 100,000 toman</div>
		<input type="hidden" name="offerId" value="p50"><button type="submit" name="operation" value="buy">Buy</button></form>`
	extra := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch {
		case request.Method == http.MethodPost && request.URL.Path == "/orders":
			close(orderEntered)
			<-releaseOrder
			fmt.Fprint(writer, `<div data-order-id="ORD-LOCK">Order confirmed</div>`)
		case request.Method == http.MethodGet && request.URL.Path == "/usage":
			usageHits.Add(1)
			fmt.Fprint(writer, `<div>Remaining traffic: 2 GB</div>`)
		default:
			http.NotFound(writer, request)
		}
	})
	client, closeServer := authenticatedTestClient(t, dashboard, extra)
	defer closeServer()
	if _, err := client.ListAddons(context.Background()); err != nil {
		t.Fatalf("ListAddons: %v", err)
	}
	quote, err := client.PreparePurchase(context.Background(), "p50")
	if err != nil {
		t.Fatalf("PreparePurchase: %v", err)
	}
	confirmDone := make(chan error, 1)
	go func() {
		_, confirmErr := client.ConfirmPurchase(context.Background(), quote, quote.ConfirmationDigest)
		confirmDone <- confirmErr
	}()
	select {
	case <-orderEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("confirmation did not reach the order endpoint")
	}
	usageDone := make(chan error, 1)
	go func() {
		_, usageErr := client.Usage(context.Background())
		usageDone <- usageErr
	}()
	select {
	case usageErr := <-usageDone:
		t.Fatalf("Usage completed during confirmation: %v", usageErr)
	case <-time.After(75 * time.Millisecond):
	}
	if usageHits.Load() != 0 {
		t.Fatal("Usage reached the portal during confirmation")
	}
	close(releaseOrder)
	if err := <-confirmDone; err != nil {
		t.Fatalf("ConfirmPurchase: %v", err)
	}
	if err := <-usageDone; err != nil {
		t.Fatalf("Usage after confirmation: %v", err)
	}
}

func TestCallerRedirectCannotReplayPurchasePOST(t *testing.T) {
	var orderPosts atomic.Int32
	var receiptHits atomic.Int32
	dashboard := `<a href="/logout">Logout</a>
		<form method="post" action="/orders"><div>50 GB extra-volume package - 100,000 toman</div>
		<input type="hidden" name="offerId" value="p50"><button type="submit" name="operation" value="buy">Buy</button></form>`
	extra := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/orders":
			if request.Method == http.MethodPost {
				orderPosts.Add(1)
			}
			http.Redirect(writer, request, "/receipt", http.StatusFound)
		case "/receipt":
			receiptHits.Add(1)
			if request.Method == http.MethodPost {
				orderPosts.Add(1)
			}
			fmt.Fprint(writer, `<div data-order-id="ORD-REPLAY">Order confirmed</div>`)
		default:
			http.NotFound(writer, request)
		}
	})
	supplied := &http.Client{CheckRedirect: func(request *http.Request, via []*http.Request) error {
		if len(via) > 0 && via[len(via)-1].URL.Path == "/orders" {
			request.Method = http.MethodPost
			request.Body = http.NoBody
			request.ContentLength = 0
		}
		return nil
	}}
	client, closeServer := authenticatedTestClient(t, dashboard, extra, WithHTTPClient(supplied))
	defer closeServer()
	if _, err := client.ListAddons(context.Background()); err != nil {
		t.Fatalf("ListAddons: %v", err)
	}
	quote, err := client.PreparePurchase(context.Background(), "p50")
	if err != nil {
		t.Fatalf("PreparePurchase: %v", err)
	}
	if _, err := client.ConfirmPurchase(context.Background(), quote, quote.ConfirmationDigest); !errors.Is(err, tci.ErrPurchaseAmbiguous) || !errors.Is(err, tci.ErrProtocolChanged) {
		t.Fatalf("ConfirmPurchase error = %v, want ErrPurchaseAmbiguous and ErrProtocolChanged", err)
	}
	if orderPosts.Load() != 1 {
		t.Fatalf("purchase POST count = %d, want exactly 1", orderPosts.Load())
	}
	if receiptHits.Load() != 0 {
		t.Fatalf("mutated redirect was followed %d times", receiptHits.Load())
	}
}

func TestPurchaseDiscoveryRejectsUnsafeBrowserFormSemantics(t *testing.T) {
	tests := []struct {
		name      string
		document  string
		formAttrs string
		inside    string
		outside   string
	}{
		{name: "base element", document: `<base href="/other/">`},
		{name: "form-associated control", outside: `<input name="external" form="purchase" value="x">`},
		{name: "non UTF-8 charset", formAttrs: ` accept-charset="windows-1256"`},
		{name: "multipart encoding", formAttrs: ` enctype="multipart/form-data"`},
		{name: "disabled fieldset", inside: `<fieldset disabled><input name="x" value="y"></fieldset>`},
		{name: "disabled optgroup", inside: `<select name="x"><optgroup disabled><option value="y">Y</option></optgroup></select>`},
		{name: "multiple select", inside: `<select name="x" multiple><option value="y" selected>Y</option></select>`},
		{name: "multiple selected options", inside: `<select name="x"><option value="x" selected>X</option><option value="y" selected>Y</option></select>`},
		{name: "selected option without value", inside: `<select name="x"><option selected>X</option></select>`},
		{name: "dirname", inside: `<input name="x" value="y" dirname="x.dir">`},
		{name: "object", inside: `<object name="x"></object>`},
		{name: "keygen", inside: `<keygen name="x">`},
		{name: "textarea", inside: `<textarea name="x">value</textarea>`},
		{name: "submit override", inside: `<button type="submit" formaction="/other" name="alternate" value="buy">Alternate</button>`},
		{name: "file input", inside: `<input type="file" name="receipt">`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var orderPosts atomic.Int32
			dashboard := `<html><head>` + test.document + `</head><body><a href="/logout">Logout</a>
				<form id="purchase" method="post" action="/orders"` + test.formAttrs + `>
				<div>50 GB extra-volume package - 100,000 toman</div><input type="hidden" name="offerId" value="p50">` + test.inside + `
				<button type="submit" name="operation" value="buy">Buy</button></form>` + test.outside + `</body></html>`
			client, closeServer := authenticatedTestClient(t, dashboard, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if request.Method == http.MethodPost {
					orderPosts.Add(1)
				}
				http.NotFound(writer, request)
			}))
			defer closeServer()
			if _, err := client.PreparePurchase(context.Background(), "p50"); !errors.Is(err, tci.ErrUnsupported) {
				t.Fatalf("PreparePurchase error = %v, want ErrUnsupported", err)
			}
			if orderPosts.Load() != 0 {
				t.Fatalf("unsafe form caused %d POST requests", orderPosts.Load())
			}
		})
	}

	outer := &html.Node{Type: html.ElementNode, Data: "form"}
	outer.AppendChild(&html.Node{Type: html.ElementNode, Data: "form"})
	if formSupportsExactSubmission(outer) {
		t.Fatal("nested form was accepted")
	}
}

func TestPurchaseDiscoveryRejectsMultipleChoiceGroups(t *testing.T) {
	tests := []struct {
		name     string
		controls string
	}{
		{
			name: "two selects",
			controls: `<select name="package">
				<option value="p10">10 GB extra-volume package - 100,000 toman</option>
				<option value="p20">20 GB extra-volume package - 180,000 toman</option>
			</select>
			<select name="bundle">
				<option value="b5">5 GB extra-volume bundle - 50,000 toman</option>
				<option value="b15">15 GB extra-volume bundle - 130,000 toman</option>
			</select>`,
		},
		{
			name: "select plus radio",
			controls: `<select name="package">
				<option value="p10">10 GB extra-volume package - 100,000 toman</option>
				<option value="p20">20 GB extra-volume package - 180,000 toman</option>
			</select>
			<label><input type="radio" name="bundle" value="b5" checked>5 GB extra-volume bundle - 50,000 toman</label>
			<label><input type="radio" name="bundle" value="b15">15 GB extra-volume bundle - 130,000 toman</label>`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var orderPosts atomic.Int32
			dashboard := `<a href="/logout">Logout</a><form method="post" action="/orders">
				<h1>Extra-volume packages</h1>` + test.controls + `
				<button type="submit" name="operation" value="buy">Buy</button></form>`
			client, closeServer := authenticatedTestClient(t, dashboard, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if request.Method == http.MethodPost && request.URL.Path == "/orders" {
					orderPosts.Add(1)
				}
				http.NotFound(writer, request)
			}))
			defer closeServer()

			if addons, err := client.ListAddons(context.Background()); !errors.Is(err, tci.ErrUnsupported) || len(addons) != 0 {
				t.Fatalf("ListAddons = %+v, %v; want no exposed offers and ErrUnsupported", addons, err)
			}
			quote, err := client.PreparePurchase(context.Background(), "p10")
			if !errors.Is(err, tci.ErrUnsupported) || quote.ConfirmationDigest != "" {
				t.Fatalf("PreparePurchase = %+v, %v; want no quote and ErrUnsupported", quote, err)
			}
			client.stateMu.RLock()
			pending := len(client.pending)
			client.stateMu.RUnlock()
			if pending != 0 {
				t.Fatalf("ambiguous form created %d pending confirmations", pending)
			}
			if orderPosts.Load() != 0 {
				t.Fatalf("ambiguous form caused %d order POSTs", orderPosts.Load())
			}
		})
	}
}

func TestOfferAmountMustBeUniqueAndNonconflicting(t *testing.T) {
	if _, ok := addonFromLabel("p50", "50 GB package, base 100,000 toman, discount 10,000 toman, final total 90,000 toman"); ok {
		t.Fatal("offer with conflicting base, discount, and final amounts was accepted")
	}
	offer, ok := addonFromLabel("p50", "50 GB package, total 100,000 toman (100,000 toman)")
	if !ok || offer.Amount != "100000" || offer.Currency != "IRT" {
		t.Fatalf("identical repeated amount was rejected or parsed incorrectly: %+v, ok=%v", offer, ok)
	}
}

func TestAddonTextIsBounded(t *testing.T) {
	label := "50 GB 100,000 toman " + strings.Repeat("x", 4096)
	offer, ok := addonFromLabel("p50", label)
	if !ok {
		t.Fatal("valid long offer was rejected")
	}
	if len([]rune(offer.Name)) != 200 || len([]rune(offer.Description)) != 512 {
		t.Fatalf("offer text lengths = %d/%d, want 200/512", len([]rune(offer.Name)), len([]rune(offer.Description)))
	}
}

func TestLoginContractStaysWithinConfiguredSubtrees(t *testing.T) {
	client, err := New(testSolver(), WithBaseURL("http://127.0.0.1/login/"))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		action  string
		captcha string
		ok      bool
	}{
		{name: "valid", action: "/login/session", captcha: "/login/securimage/securimage_show.php", ok: true},
		{name: "hostile action", action: "/admin/delete", captcha: "/login/securimage/securimage_show.php"},
		{name: "sibling action", action: "/login-other/delete", captcha: "/login/securimage/securimage_show.php"},
		{name: "hostile captcha", action: "/login/session", captcha: "/account/image"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			payload := fmt.Sprintf(`<form method="post" action=%q><input type="text" name="username"><input type="password" name="password">
				<input type="text" name="captchaCode"><input type="hidden" name="csrfToken" value="token"><img id="captcha" src=%q></form>`, test.action, test.captcha)
			document, parseErr := requireDocument([]byte(payload))
			if parseErr != nil {
				t.Fatal(parseErr)
			}
			_, parseErr = parseLoginContract(client, document, client.baseURL)
			if test.ok && parseErr != nil {
				t.Fatalf("parseLoginContract: %v", parseErr)
			}
			if !test.ok && !errors.Is(parseErr, tci.ErrProtocolChanged) {
				t.Fatalf("parseLoginContract error = %v, want ErrProtocolChanged", parseErr)
			}
		})
	}
}

func TestAuthenticatedMarkerRequiresVisibleEvidence(t *testing.T) {
	documentURL, err := url.Parse("https://myftth.tci.ir/dashboard")
	if err != nil {
		t.Fatal(err)
	}
	hidden := []string{
		`<a hidden href="/logout">Logout</a>`,
		`<template><a href="/logout">Logout</a></template>`,
		`<noscript><a href="/logout">Logout</a></noscript>`,
		`<a style="DISPLAY: none !IMPORTANT" href="/logout">Logout</a>`,
		`<div style="visibility:hidden"><button name="logout">Logout</button></div>`,
		`<input type="hidden" name="logout" value="Logout">`,
		`<button id="logout-modal-cancel">Cancel</button>`,
		`<a href="/account/logout-modal-cancel">Cancel</a>`,
		`<form action="/logout"><button type="button">Cancel</button></form>`,
	}
	for _, payload := range hidden {
		document, err := requireDocument([]byte(payload))
		if err != nil {
			t.Fatal(err)
		}
		if hasAuthenticatedMarker(document, documentURL) {
			t.Fatalf("hidden marker authenticated: %s", payload)
		}
	}
	document, err := requireDocument([]byte(`<a href="/logout">Logout</a>`))
	if err != nil || !hasAuthenticatedMarker(document, documentURL) {
		t.Fatalf("visible logout marker was not accepted: %v", err)
	}
}

func TestPurchaseOutcomeNeedsExactNonContradictoryEvidence(t *testing.T) {
	tests := []struct {
		name        string
		payload     string
		contentType string
		want        purchaseOutcome
	}{
		{name: "visible success", payload: `<div data-order-id="ORD-7">Order confirmed</div>`, contentType: "text/html", want: purchaseAccepted},
		{name: "success without ID", payload: `<div>Order confirmed</div>`, contentType: "text/html", want: purchaseUnknown},
		{name: "unbound stale HTML ID", payload: `<div data-order-id="OLD-7">Previous order</div><div>Order confirmed</div>`, contentType: "text/html", want: purchaseUnknown},
		{name: "conflicting HTML IDs", payload: `<div data-order-id="OLD-7">Previous order</div><div data-order-id="NEW-8">Order confirmed</div>`, contentType: "text/html", want: purchaseUnknown},
		{name: "hidden success", payload: `<template>Order confirmed</template>`, contentType: "text/html", want: purchaseUnknown},
		{name: "contradictory HTML", payload: `<div>Order confirmed; payment failed</div>`, contentType: "text/html", want: purchaseUnknown},
		{name: "order ID only", payload: `<div>Order ID: ORD-7</div>`, contentType: "text/html", want: purchaseUnknown},
		{name: "exact JSON success", payload: `{"success":true,"status":"accepted","orderId":"ORD-7"}`, contentType: "application/json", want: purchaseAccepted},
		{name: "consistent JSON aliases", payload: `{"success":true,"ok":true,"status":"accepted","state":"confirmed","orderId":"ORD-7","referenceId":"ORD-7"}`, contentType: "application/json", want: purchaseAccepted},
		{name: "conflicting JSON booleans", payload: `{"success":true,"accepted":false,"status":"accepted","orderId":"ORD-7"}`, contentType: "application/json", want: purchaseUnknown},
		{name: "conflicting JSON statuses", payload: `{"success":true,"status":"accepted","state":"failed","orderId":"ORD-7"}`, contentType: "application/json", want: purchaseUnknown},
		{name: "conflicting JSON accepted and pending states", payload: `{"success":true,"status":"accepted","state":"pending","orderId":"ORD-7"}`, contentType: "application/json", want: purchaseUnknown},
		{name: "conflicting JSON order IDs", payload: `{"success":true,"status":"accepted","orderId":"ORD-7","referenceId":"ORD-8"}`, contentType: "application/json", want: purchaseUnknown},
		{name: "duplicate contradictory JSON key", payload: `{"success":true,"success":false,"status":"accepted","orderId":"ORD-7"}`, contentType: "application/json", want: purchaseUnknown},
		{name: "JSON success without ID", payload: `{"success":true,"status":"accepted"}`, contentType: "application/json", want: purchaseUnknown},
		{name: "unsuccessful JSON", payload: `{"status":"unsuccessful"}`, contentType: "application/json", want: purchaseRejected},
		{name: "contradictory JSON", payload: `{"success":true,"status":"failed"}`, contentType: "application/json", want: purchaseUnknown},
		{name: "trailing JSON", payload: `{"success":true}{"success":true}`, contentType: "application/json", want: purchaseUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, got := parsePurchaseOutcome([]byte(test.payload), test.contentType, time.Now())
			if got != test.want {
				t.Fatalf("outcome = %v, want %v", got, test.want)
			}
		})
	}
}

func TestPurchaseOutcomeRejectsCSSHiddenReceiptEvidence(t *testing.T) {
	tests := []struct {
		name   string
		markup string
	}{
		{name: "hidden attribute", markup: `<div hidden data-order-id="ORD-HIDDEN">Order confirmed</div>`},
		{name: "aria hidden", markup: `<div aria-hidden="true" data-order-id="ORD-ARIA">Order confirmed</div>`},
		{name: "d none", markup: `<div class="alert d-none" data-order-id="ORD-DNONE">Order confirmed</div>`},
		{name: "collapse ancestor", markup: `<section class="collapse"><div data-order-id="ORD-COLLAPSE">Order confirmed</div></section>`},
		{name: "invisible mixed case", markup: `<div class="alert INVISIBLE" data-order-id="ORD-INVISIBLE">Order confirmed</div>`},
		{name: "hidden class", markup: `<div class="hidden" data-order-id="ORD-CLASS">Order confirmed</div>`},
		{name: "display none", markup: `<div style="DISPLAY: none !IMPORTANT" data-order-id="ORD-DISPLAY">Order confirmed</div>`},
		{name: "visibility hidden ancestor", markup: `<section style="visibility: hidden"><div data-order-id="ORD-VISIBILITY">Order confirmed</div></section>`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			receipt, outcome := parsePurchaseOutcome([]byte(test.markup), "text/html", time.Now())
			if outcome != purchaseUnknown || receipt != (tci.Receipt{}) {
				t.Fatalf("hidden receipt evidence produced receipt=%+v outcome=%v", receipt, outcome)
			}
		})
	}
}

func TestPendingPurchaseQuotesAreCapped(t *testing.T) {
	dashboard := `<a href="/logout">Logout</a><form method="post" action="/orders">
		<div>50 GB extra-volume package - 100,000 toman</div><input type="hidden" name="offerId" value="p50">
		<button type="submit" name="operation" value="buy">Buy</button></form>`
	client, closeServer := authenticatedTestClient(t, dashboard, nil)
	defer closeServer()
	if _, err := client.ListAddons(context.Background()); err != nil {
		t.Fatalf("ListAddons: %v", err)
	}
	for index := 0; index < maximumPendingPurchases; index++ {
		if _, err := client.PreparePurchase(context.Background(), "p50"); err != nil {
			t.Fatalf("PreparePurchase %d: %v", index, err)
		}
	}
	if _, err := client.PreparePurchase(context.Background(), "p50"); !errors.Is(err, tci.ErrUnsupported) {
		t.Fatalf("over-cap PreparePurchase error = %v, want ErrUnsupported", err)
	}
}

func TestConfiguredUTF8FormCharsetIsAccepted(t *testing.T) {
	form, err := html.Parse(strings.NewReader(`<form accept-charset="UTF-8"></form>`))
	if err != nil {
		t.Fatal(err)
	}
	forms := elements(form, "form")
	if len(forms) != 1 || !formSupportsExactSubmission(forms[0]) {
		t.Fatal("UTF-8 form charset was rejected")
	}
}
