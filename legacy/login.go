package legacy

import (
	"context"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"strings"

	tci "github.com/atomicdeploy/tci-captcha"
	"github.com/atomicdeploy/tci-captcha/captcha"
	"golang.org/x/net/html"
)

// ExistingAuthenticatedSessionError reports that an explicit Login reached an
// already-authenticated page before the supplied credentials were submitted.
// The client cannot prove that page belongs to those credentials, so it clears
// all local session state and cookies. Callers should construct a fresh Client
// and retry rather than adopting the unknown session.
type ExistingAuthenticatedSessionError struct{}

func (*ExistingAuthenticatedSessionError) Error() string {
	return "legacy: login encountered an existing authenticated session; use a fresh Client"
}

func (*ExistingAuthenticatedSessionError) Unwrap() error { return tci.ErrProtocolChanged }

// Login performs one serialized page -> captcha -> solve -> POST exchange. It
// deliberately does not retry: a retry must start with a newly observed form
// action, cookie session, and captcha image.
func (c *Client) Login(ctx context.Context, credentials tci.Credentials) (returnErr error) {
	release, err := c.beginOperation(ctx)
	if err != nil {
		return err
	}
	defer release()

	// An explicit login always starts a new session generation. This invalidates
	// prior purchase contracts before any request and prevents a failed re-login
	// from leaving the old authenticated state usable.
	c.expireSession()
	if err := c.resetCookieJar(); err != nil {
		return err
	}
	loginSucceeded := false
	defer func() {
		if loginSucceeded {
			return
		}
		c.expireSession()
		if err := c.resetCookieJar(); err != nil {
			returnErr = errors.Join(returnErr, err)
		}
	}()

	if err := checkContext(ctx); err != nil {
		return err
	}
	if strings.TrimSpace(credentials.Username) == "" || credentials.Password == "" {
		return fmt.Errorf("%w: username and password are required", tci.ErrAuthRejected)
	}

	initial, err := c.get(ctx, c.base, c.htmlLimit, "text/html,application/xhtml+xml")
	if err != nil {
		return err
	}
	if !isSuccessStatus(initial.StatusCode) {
		return fmt.Errorf("%w: login page returned HTTP %d", tci.ErrProtocolChanged, initial.StatusCode)
	}
	doc, err := parseHTML(initial.Body)
	if err != nil {
		return err
	}
	if _, present := loginForm(doc); !present && hasAuthenticatedMarker(doc, initial.URL) {
		return &ExistingAuthenticatedSessionError{}
	}

	contract, found, err := c.parseLoginContract(doc, initial.URL)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("%w: neither login form nor authenticated marker was found", tci.ErrProtocolChanged)
	}

	image, err := c.get(ctx, contract.captchaURL, c.captchaLimit, "image/*")
	if err != nil {
		return err
	}
	if !isSuccessStatus(image.StatusCode) {
		return fmt.Errorf("%w: captcha returned HTTP %d", tci.ErrProtocolChanged, image.StatusCode)
	}
	mediaType, _, parseErr := mime.ParseMediaType(image.ContentType)
	if parseErr != nil || !strings.HasPrefix(strings.ToLower(mediaType), "image/") {
		return fmt.Errorf("%w: captcha response is not an image", tci.ErrProtocolChanged)
	}

	profile := c.captchaProfile
	result, err := c.solver.Solve(ctx, captcha.Challenge{
		Site:        tci.SiteInternet,
		Image:       image.Body,
		ContentType: mediaType,
		Profile:     profile,
		ProfileName: profile.Name,
	})
	if err != nil {
		return err
	}
	result, err = captcha.ValidateResult(result, profile)
	if err != nil {
		return err
	}
	solved := result.Text

	values := url.Values{
		"redirect":     {contract.redirect},
		"username":     {credentials.Username},
		"password":     {credentials.Password},
		"captcha":      {solved},
		"LoginFromWeb": {"1"},
	}
	loggedInPage, err := c.postFormFrom(ctx, contract.action, values, contract.sourcePage)
	if err != nil {
		return err
	}
	if loggedInPage.StatusCode == http.StatusUnauthorized || loggedInPage.StatusCode == http.StatusForbidden {
		return fmt.Errorf("%w: login returned HTTP %d", tci.ErrAuthRejected, loggedInPage.StatusCode)
	}
	if !isSuccessStatus(loggedInPage.StatusCode) {
		return fmt.Errorf("%w: login returned HTTP %d", tci.ErrProtocolChanged, loggedInPage.StatusCode)
	}
	postDoc, err := parseHTML(loggedInPage.Body)
	if err != nil {
		return err
	}
	if _, stillLogin := loginForm(postDoc); stillLogin {
		return classifyLoginRejection(postDoc)
	}
	if hasAuthenticatedMarker(postDoc, loggedInPage.URL) {
		c.setLoggedIn(true)
		loginSucceeded = true
		return nil
	}

	// Some deployments acknowledge the POST with a neutral interstitial. A
	// single read-only panel fetch is enough to confirm the cookie state.
	panel, err := c.get(ctx, c.base, c.htmlLimit, "text/html,application/xhtml+xml")
	if err != nil {
		return err
	}
	if panel.StatusCode == http.StatusUnauthorized || panel.StatusCode == http.StatusForbidden {
		return fmt.Errorf("%w: login verification returned HTTP %d", tci.ErrAuthRejected, panel.StatusCode)
	}
	if !isSuccessStatus(panel.StatusCode) {
		return fmt.Errorf("%w: login verification returned HTTP %d", tci.ErrProtocolChanged, panel.StatusCode)
	}
	panelDoc, err := parseHTML(panel.Body)
	if err != nil {
		return err
	}
	if _, loginAgain := loginForm(panelDoc); loginAgain {
		return classifyLoginRejection(panelDoc)
	}
	if !hasAuthenticatedMarker(panelDoc, panel.URL) {
		return fmt.Errorf("%w: login outcome has no authenticated marker", tci.ErrProtocolChanged)
	}
	c.setLoggedIn(true)
	loginSucceeded = true
	return nil
}

func classifyLoginRejection(doc *html.Node) error {
	text := strings.ToLower(visibleText(doc))
	if captchaRejectionIsExplicit(text) {
		return fmt.Errorf("%w: portal rejected the captcha", tci.ErrCaptchaRejected)
	}
	return fmt.Errorf("%w: portal returned the login form", tci.ErrAuthRejected)
}

func captchaRejectionIsExplicit(text string) bool {
	negative := []string{"اشتباه", "نادرست", "نامعتبر", "غلط", "صحیح نمی", "صحيح نمي", "خطا", "failed", "invalid"}
	textRunes := []rune(text)
	for _, keyword := range []string{"کد امنیتی", "کد امنيتي", "captcha"} {
		keywordRunes := []rune(keyword)
		for runeIndex := 0; runeIndex+len(keywordRunes) <= len(textRunes); runeIndex++ {
			if !equalRunes(textRunes[runeIndex:runeIndex+len(keywordRunes)], keywordRunes) {
				continue
			}
			start, end := runeIndex-40, runeIndex+len(keywordRunes)+40
			if start < 0 {
				start = 0
			}
			if end > len(textRunes) {
				end = len(textRunes)
			}
			if containsAny(string(textRunes[start:end]), negative...) {
				return true
			}
		}
	}
	return false
}

func equalRunes(a, b []rune) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (c *Client) setLoggedIn(value bool) {
	c.stateMu.Lock()
	if value {
		c.loggedIn = true
	} else {
		c.generation++
		c.loggedIn = false
		clear(c.prepared)
	}
	c.stateMu.Unlock()
}

func (c *Client) expireSession() { c.setLoggedIn(false) }
