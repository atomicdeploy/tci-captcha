package legacy

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	tci "github.com/atomicdeploy/tci-captcha"
)

func TestLoginRedirectCannotReplayPOST(t *testing.T) {
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var loginPosts atomic.Int32
			var replayedPosts atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				switch {
				case request.Method == http.MethodGet && request.URL.Path == "/panel/":
					fmt.Fprint(writer, loginHTML("/panel/login/token", "/panel/captcha", ""))
				case request.Method == http.MethodGet && request.URL.Path == "/panel/captcha":
					writer.Header().Set("Content-Type", "image/png")
					fmt.Fprint(writer, "image")
				case request.Method == http.MethodPost && request.URL.Path == "/panel/login/token":
					loginPosts.Add(1)
					writer.Header().Set("Location", "/panel/login/replayed")
					writer.WriteHeader(status)
				case request.Method == http.MethodPost && request.URL.Path == "/panel/login/replayed":
					replayedPosts.Add(1)
					fmt.Fprint(writer, authenticatedHTML("must not authenticate"))
				default:
					http.NotFound(writer, request)
				}
			}))
			defer server.Close()

			client := newTestClient(t, server, fixedSolver("12345"))
			err := client.Login(context.Background(), tci.Credentials{Username: "user", Password: "password"})
			if !errors.Is(err, tci.ErrProtocolChanged) {
				t.Fatalf("Login error = %v, want ErrProtocolChanged", err)
			}
			if loginPosts.Load() != 1 {
				t.Fatalf("login POST count = %d, want exactly 1", loginPosts.Load())
			}
			if replayedPosts.Load() != 0 {
				t.Fatalf("redirect replayed the login POST %d times", replayedPosts.Load())
			}
			if client.loggedIn {
				t.Fatal("redirect replay authenticated the client")
			}
		})
	}
}

func TestLoginContractRequiresUniqueBoundCaptchaAndSafeForm(t *testing.T) {
	base, err := parseBaseURL("http://127.0.0.1/panel/")
	if err != nil {
		t.Fatal(err)
	}
	client := &Client{base: base}
	pageURL, err := url.Parse("http://127.0.0.1/panel/")
	if err != nil {
		t.Fatal(err)
	}
	form := func(action, attributes, image, extra string) string {
		return `<form method="post" action="` + action + `"` + attributes + `>
			<input type="hidden" name="redirect" value="/panel/account"><input name="username">
			<input type="password" name="password"><input name="captcha">` + image + extra + `
			<button name="LoginFromWeb">Login</button></form>`
	}
	image := `<img id="loginCaptchaImage" src="/panel/captcha">`
	valid := form("/panel/login/session-token", "", image, "")
	tests := []struct {
		name    string
		payload string
		ok      bool
	}{
		{name: "valid", payload: valid, ok: true},
		{name: "hidden duplicate image ignored", payload: valid + `<img hidden id="loginCaptchaImage" src="/decoy">`, ok: true},
		{name: "missing opaque action", payload: form("/panel/login", "", image, "")},
		{name: "action outside login path", payload: form("/panel/admin/delete", "", image, "")},
		{name: "action query", payload: form("/panel/login/token?next=delete", "", image, "")},
		{name: "non UTF-8 charset", payload: form("/panel/login/token", ` accept-charset="windows-1256"`, image, "")},
		{name: "multipart encoding", payload: form("/panel/login/token", ` enctype="multipart/form-data"`, image, "")},
		{name: "extra required control", payload: form("/panel/login/token", "", image, `<input name="otp" required>`)},
		{name: "captcha outside form", payload: form("/panel/login/token", "", "", "") + image},
		{name: "duplicate visible captcha", payload: valid + image},
		{name: "multiple visible login forms", payload: valid + valid},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			document, parseErr := parseHTML([]byte(`<html><body>` + test.payload + `</body></html>`))
			if parseErr != nil {
				t.Fatal(parseErr)
			}
			_, found, parseErr := client.parseLoginContract(document, pageURL)
			if test.ok {
				if parseErr != nil || !found {
					t.Fatalf("parseLoginContract = found %v, error %v", found, parseErr)
				}
				return
			}
			if !found || !errors.Is(parseErr, tci.ErrProtocolChanged) {
				t.Fatalf("parseLoginContract = found %v, error %v; want protocol rejection", found, parseErr)
			}
		})
	}
}

func TestAuthenticatedMarkerRequiresActionableLogoutTarget(t *testing.T) {
	pageURL, err := url.Parse("https://internet.tci.ir/panel/account")
	if err != nil {
		t.Fatal(err)
	}
	falseMarkers := []string{
		`<a hidden href="/panel/logout">Logout</a>`,
		`<template><a href="/panel/logout">Logout</a></template>`,
		`<button id="logout-modal-cancel">Cancel</button>`,
		`<input type="hidden" name="logout" value="Logout">`,
		`<a href="/panel/logout-modal-cancel">Cancel</a>`,
		`<form action="/panel/logout"><button type="button">Cancel</button></form>`,
		`<a href="https://example.com/logout">Logout</a>`,
	}
	for _, payload := range falseMarkers {
		document, parseErr := parseHTML([]byte(payload))
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		if hasAuthenticatedMarker(document, pageURL) {
			t.Fatalf("non-actionable marker authenticated: %s", payload)
		}
	}
	document, err := parseHTML([]byte(`<a href="/panel/logout">Logout</a>`))
	if err != nil || !hasAuthenticatedMarker(document, pageURL) {
		t.Fatalf("visible logout link was not accepted: %v", err)
	}
}

func TestLoginRejectsNonSuccessPOSTEvenWithLogoutMarker(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch {
		case request.Method == http.MethodGet && request.URL.Path == "/panel/":
			fmt.Fprint(writer, loginHTML("/panel/login/token", "/panel/captcha", ""))
		case request.Method == http.MethodGet && request.URL.Path == "/panel/captcha":
			writer.Header().Set("Content-Type", "image/png")
			writer.Write([]byte("image"))
		case request.Method == http.MethodPost && request.URL.Path == "/panel/login/token":
			writer.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(writer, authenticatedHTML("must not authenticate"))
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()
	client := newTestClient(t, server, fixedSolver("12345"))
	err := client.Login(context.Background(), tci.Credentials{Username: "user", Password: "password"})
	if !errors.Is(err, tci.ErrProtocolChanged) {
		t.Fatalf("Login error = %v, want ErrProtocolChanged", err)
	}
	if client.loggedIn {
		t.Fatal("non-success POST authenticated the client")
	}
}

func TestLoginRejectsNonSuccessVerificationEvenWithLogoutMarker(t *testing.T) {
	panelGets := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch {
		case request.Method == http.MethodGet && request.URL.Path == "/panel/":
			panelGets++
			if panelGets == 1 {
				fmt.Fprint(writer, loginHTML("/panel/login/token", "/panel/captcha", ""))
				return
			}
			writer.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(writer, authenticatedHTML("must not authenticate"))
		case request.Method == http.MethodGet && request.URL.Path == "/panel/captcha":
			writer.Header().Set("Content-Type", "image/png")
			writer.Write([]byte("image"))
		case request.Method == http.MethodPost && request.URL.Path == "/panel/login/token":
			fmt.Fprint(writer, `<p>Processing</p>`)
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()
	client := newTestClient(t, server, fixedSolver("12345"))
	err := client.Login(context.Background(), tci.Credentials{Username: "user", Password: "password"})
	if !errors.Is(err, tci.ErrProtocolChanged) {
		t.Fatalf("Login error = %v, want ErrProtocolChanged", err)
	}
	if client.loggedIn {
		t.Fatal("non-success verification authenticated the client")
	}
}
