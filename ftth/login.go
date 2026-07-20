package ftth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"unicode"

	tci "github.com/atomicdeploy/tci-captcha"
	"github.com/atomicdeploy/tci-captcha/captcha"
)

// Login establishes an authenticated FTTH portal session. The complete GET
// form -> GET CAPTCHA -> solve -> POST form exchange is serialized and uses a
// single cookie jar.
func (client *Client) Login(ctx context.Context, credentials tci.Credentials) error {
	if ctx == nil {
		return errors.New("ftth: context must not be nil")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := client.beginOperation(ctx); err != nil {
		return err
	}
	defer client.endOperation()

	client.loginMu.Lock()
	defer client.loginMu.Unlock()
	client.purchaseMu.Lock()
	defer client.purchaseMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	client.expireSession()
	if err := client.resetCookieJar(); err != nil {
		return err
	}
	if strings.TrimSpace(credentials.Username) == "" || credentials.Password == "" {
		return fmt.Errorf("%w: username and password are required", tci.ErrAuthRejected)
	}

	loginPage, err := client.send(ctx, http.MethodGet, client.baseURL, nil, nil, client.htmlLimit)
	if err != nil {
		return err
	}
	if statusErr := statusError(loginPage.status, true); statusErr != nil {
		return fmt.Errorf("ftth: fetch login form: %w", statusErr)
	}
	loginDocument, err := requireDocument(loginPage.body)
	if err != nil {
		return err
	}
	contract, err := parseLoginContract(client, loginDocument, loginPage.url)
	if err != nil {
		return err
	}

	captchaHeaders := make(http.Header)
	captchaHeaders.Set("Referer", loginPage.url.String())
	challengeImage, err := client.send(ctx, http.MethodGet, contract.captchaURL, nil, captchaHeaders, client.imageLimit)
	if err != nil {
		return err
	}
	if statusErr := statusError(challengeImage.status, true); statusErr != nil {
		return fmt.Errorf("ftth: fetch CAPTCHA: %w", statusErr)
	}
	if !isImageContentType(challengeImage.contentType) {
		return fmt.Errorf("%w: CAPTCHA response is not an image", tci.ErrProtocolChanged)
	}

	profile := client.captchaProfile
	result, err := client.solver.Solve(ctx, captcha.Challenge{
		Site:        tci.SiteFTTH,
		Image:       challengeImage.body,
		ContentType: challengeImage.contentType,
		Profile:     profile,
		ProfileName: profile.Name,
	})
	if err != nil {
		return fmt.Errorf("ftth: solve CAPTCHA: %w", err)
	}
	result, err = captcha.ValidateResult(result, profile)
	if err != nil {
		return fmt.Errorf("ftth: validate CAPTCHA result: %w", err)
	}
	answer := strings.TrimSpace(result.Text)
	if !validCaptchaAnswer(answer) {
		return fmt.Errorf("%w: solver returned an invalid answer", tci.ErrProtocolChanged)
	}

	fields := cloneValues(contract.hidden)
	fields.Set(contract.usernameName, credentials.Username)
	fields.Set(contract.passwordName, credentials.Password)
	fields.Set(contract.captchaName, answer)
	encodedFields := fields.Encode()
	// Drop the values as soon as the encoded request body has been made. They
	// are never retained in Client state or included in errors.
	fields.Set(contract.usernameName, "")
	fields.Set(contract.passwordName, "")
	fields.Set(contract.captchaName, "")

	postHeaders := make(http.Header)
	postHeaders.Set("Content-Type", "application/x-www-form-urlencoded")
	postHeaders.Set("Referer", loginPage.url.String())
	postHeaders.Set("Origin", originString(client.baseURL))
	loginResult, err := client.send(ctx, http.MethodPost, contract.action, strings.NewReader(encodedFields), postHeaders, client.htmlLimit)
	encodedFields = ""
	if err != nil {
		return err
	}
	if statusErr := statusError(loginResult.status, true); statusErr != nil {
		return fmt.Errorf("ftth: submit login form: %w", statusErr)
	}

	finalPage, err := client.followLoginResult(ctx, loginResult)
	if err != nil {
		return err
	}
	document, err := requireDocument(finalPage.body)
	if err != nil {
		return err
	}
	if containsLoginForm(document) {
		return fmt.Errorf("ftth: login rejected: %w", classifyLoginRejection(document))
	}
	if !hasAuthenticatedMarker(document, finalPage.url) {
		return fmt.Errorf("%w: login response has no authenticated-session marker", tci.ErrProtocolChanged)
	}

	client.replaceState(true, finalPage.url, finalPage.body)
	return nil
}

func isImageContentType(contentType string) bool {
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return false
	}
	return strings.HasPrefix(strings.ToLower(mediaType), "image/")
}

func validCaptchaAnswer(answer string) bool {
	if answer == "" || len(answer) > 64 {
		return false
	}
	for _, character := range answer {
		if unicode.IsControl(character) || unicode.IsSpace(character) {
			return false
		}
	}
	return true
}

func originString(target *url.URL) string {
	return target.Scheme + "://" + target.Host
}

type loginJSON struct {
	Success  *bool  `json:"success"`
	OK       *bool  `json:"ok"`
	Message  string `json:"message"`
	Error    string `json:"error"`
	Redirect string `json:"redirect"`
	URL      string `json:"url"`
}

func (client *Client) followLoginResult(ctx context.Context, response responseData) (responseData, error) {
	mediaType, _, _ := mime.ParseMediaType(response.contentType)
	if mediaType != "application/json" && mediaType != "text/json" {
		return response, nil
	}

	var result loginJSON
	decoder := json.NewDecoder(bytes.NewReader(response.body))
	if err := decoder.Decode(&result); err != nil {
		return responseData{}, fmt.Errorf("%w: malformed login JSON", tci.ErrProtocolChanged)
	}
	succeeded := result.Success
	if succeeded == nil {
		succeeded = result.OK
	}
	if succeeded == nil {
		return responseData{}, fmt.Errorf("%w: login JSON omitted success state", tci.ErrProtocolChanged)
	}
	if !*succeeded {
		message := strings.ToLower(strings.TrimSpace(result.Message + " " + result.Error))
		if loginMessageMentionsCaptcha(message) {
			return responseData{}, fmt.Errorf("ftth: login rejected: %w", tci.ErrCaptchaRejected)
		}
		return responseData{}, fmt.Errorf("ftth: login rejected: %w", tci.ErrAuthRejected)
	}

	redirect := strings.TrimSpace(result.Redirect)
	if redirect == "" {
		redirect = strings.TrimSpace(result.URL)
	}
	if redirect == "" {
		return responseData{}, fmt.Errorf("%w: successful login JSON omitted a destination", tci.ErrProtocolChanged)
	}
	target, err := client.resolve(response.url, redirect)
	if err != nil {
		return responseData{}, err
	}
	headers := make(http.Header)
	headers.Set("Referer", response.url.String())
	page, err := client.send(ctx, http.MethodGet, target, nil, headers, client.htmlLimit)
	if err != nil {
		return responseData{}, err
	}
	if statusErr := statusError(page.status, false); statusErr != nil {
		return responseData{}, fmt.Errorf("ftth: follow login destination: %w", statusErr)
	}
	return page, nil
}

func loginMessageMentionsCaptcha(message string) bool {
	if strings.Contains(message, "captcha") || strings.Contains(message, "security code") {
		return true
	}
	return strings.Contains(message, "کد امنیتی") || strings.Contains(message, "عبارت امنیتی")
}
