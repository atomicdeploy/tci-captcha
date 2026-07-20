package main

import (
	"bytes"
	"encoding/json"
	"html/template"
	"image"
	"image/png"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"path"
	"strings"
	"testing"
	"time"

	tci "github.com/atomicdeploy/tci-captcha"
	"github.com/atomicdeploy/tci-captcha/captcha"
	"github.com/atomicdeploy/tci-captcha/dataset"
)

func TestHandlerListsLabelsSupportsCorrectionsAndHardensRequests(t *testing.T) {
	server, stored := newTestLabelServer(t)
	handler := server.handler()

	evilHost := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/images", nil)
	evilHost.Host = "attacker.example"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, evilHost)
	if response.Code != http.StatusMisdirectedRequest {
		t.Fatalf("evil Host status = %d", response.Code)
	}

	evilOrigin := labelRequest(t, server, stored, "12345")
	evilOrigin.Header.Set("Origin", "https://attacker.example")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, evilOrigin)
	if response.Code != http.StatusForbidden {
		t.Fatalf("evil Origin status = %d", response.Code)
	}

	response = httptest.NewRecorder()
	handler.ServeHTTP(response, labelRequest(t, server, stored, "12345"))
	if response.Code != http.StatusCreated {
		t.Fatalf("initial label status = %d: %s", response.Code, response.Body.String())
	}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, labelRequest(t, server, stored, "54321"))
	if response.Code != http.StatusCreated {
		t.Fatalf("correction status = %d: %s", response.Code, response.Body.String())
	}

	request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/images", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("list status/headers = %d, %v", response.Code, response.Header())
	}
	var items []imageItem
	if err := json.Unmarshal(response.Body.Bytes(), &items); err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Label != "54321" {
		t.Fatalf("listed items = %+v", items)
	}
	if strings.Contains(indexHTML, ".filter(x=>!x.label)") {
		t.Fatal("UI still hides labeled images and prevents corrections")
	}
}

func TestLabelHandlerRejectsTrailingJSONInvalidSiteAndBadCSRF(t *testing.T) {
	server, stored := newTestLabelServer(t)
	handler := server.handler()
	valid := labelRequest(t, server, stored, "12345")
	validBody, err := io.ReadAll(valid.Body)
	if err != nil {
		t.Fatal(err)
	}
	valid.Body.Close()
	trailing := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/labels", bytes.NewReader(append(validBody, []byte(` {}`)...)))
	trailing.Header.Set("X-CSRF-Token", server.csrf)
	trailing.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, trailing)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("trailing JSON status = %d", response.Code)
	}

	invalidSiteBody, _ := json.Marshal(map[string]string{
		"site": "../../outside", "sha256": stored.SHA256, "file": stored.File, "label": "12345",
	})
	invalidSite := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/labels", bytes.NewReader(invalidSiteBody))
	invalidSite.Header.Set("X-CSRF-Token", server.csrf)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, invalidSite)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid-site status = %d", response.Code)
	}

	badCSRF := labelRequest(t, server, stored, "12345")
	badCSRF.Header.Set("X-CSRF-Token", "wrong")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, badCSRF)
	if response.Code != http.StatusForbidden {
		t.Fatalf("bad-CSRF status = %d", response.Code)
	}
}

func TestImageHandlerAndLoopbackValidation(t *testing.T) {
	server, stored := newTestLabelServer(t)
	request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/image/internet/"+path.Base(stored.File), nil)
	response := httptest.NewRecorder()
	server.handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.HasPrefix(response.Header().Get("Content-Type"), "image/png") {
		t.Fatalf("image response = %d, %q", response.Code, response.Header().Get("Content-Type"))
	}
	for _, address := range []string{"127.0.0.1:8765", "[::1]:8765", "localhost:8765"} {
		if !isLoopbackListen(address) {
			t.Errorf("isLoopbackListen(%q) = false", address)
		}
	}
	for _, address := range []string{"0.0.0.0:8765", "192.0.2.1:8765", "attacker.example:8765"} {
		if isLoopbackListen(address) {
			t.Errorf("isLoopbackListen(%q) = true", address)
		}
	}
}

func TestExportProfileOverridesAreExplicitAndValidated(t *testing.T) {
	legacyOverrides := profileOverrides{
		charset: "01", minLength: 5, maxLength: 5,
		charsetSet: true, minLengthSet: true, maxLengthSet: true,
	}
	profile, err := legacyOverrides.profile(tci.SiteInternet)
	if err != nil || profile.Name != captcha.LegacyProfileName || profile.Charset != "01" ||
		profile.MinLength != 5 || profile.MaxLength != 5 || profile.CasePolicy != captcha.CasePolicyExact {
		t.Fatalf("legacy override profile = %+v, %v", profile, err)
	}
	if err := validateProfileOverrideMode("", legacyOverrides); err == nil {
		t.Fatal("profile overrides were accepted in labeling UI mode")
	}
	if err := validateProfileOverrideMode("model.json", legacyOverrides); err != nil {
		t.Fatalf("export mode rejected overrides: %v", err)
	}

	ftthOverrides := profileOverrides{
		charset: captcha.SecurimageUpstreamDefaultCharset, casePolicy: string(captcha.CasePolicyExact),
		charsetSet: true, casePolicySet: true,
	}
	profile, err = ftthOverrides.profile(tci.SiteFTTH)
	if err != nil || profile.CasePolicy != captcha.CasePolicyExact || profile.Charset != captcha.SecurimageUpstreamDefaultCharset {
		t.Fatalf("case-sensitive FTTH override profile = %+v, %v", profile, err)
	}
	if _, err := (profileOverrides{charset: "00", charsetSet: true}).profile(tci.SiteInternet); err == nil {
		t.Fatal("duplicate override charset was accepted")
	}
	if _, err := (profileOverrides{minLength: 0, minLengthSet: true}).profile(tci.SiteInternet); err == nil {
		t.Fatal("explicit zero minimum length was accepted")
	}
	if _, err := (profileOverrides{casePolicy: "unknown", casePolicySet: true}).profile(tci.SiteFTTH); err == nil {
		t.Fatal("unknown case policy was accepted")
	}
	if _, err := (profileOverrides{
		charset: captcha.SecurimageUpstreamDefaultCharset, casePolicy: string(captcha.CasePolicyASCIILower),
		charsetSet: true, casePolicySet: true,
	}).profile(tci.SiteFTTH); err == nil {
		t.Fatal("non-canonical charset was accepted for ascii-lower policy")
	}
	if _, err := (profileOverrides{}).profile(tci.Site("other")); err == nil {
		t.Fatal("unsupported training site was accepted")
	}
}

func TestProductionHoldoutOptionsMayOnlyTightenExportGate(t *testing.T) {
	t.Parallel()
	valid := dataset.HoldoutOptions{
		MinimumHoldoutImages:       dataset.ProductionMinimumHoldoutImages,
		MinimumExactStringAccuracy: dataset.ProductionMinimumExactStringAccuracy,
		MinimumCharacterAccuracy:   dataset.ProductionMinimumCharacterAccuracy,
		MaximumAbstentionRate:      dataset.ProductionMaximumAbstentionRate,
	}
	if err := validateProductionHoldoutOptions(valid); err != nil {
		t.Fatalf("default production gate: %v", err)
	}
	tighter := valid
	tighter.MinimumHoldoutImages++
	tighter.MinimumExactStringAccuracy = 1
	tighter.MinimumCharacterAccuracy = 1
	if err := validateProductionHoldoutOptions(tighter); err != nil {
		t.Fatalf("tighter production gate: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*dataset.HoldoutOptions)
	}{
		{name: "too few holdout images", mutate: func(options *dataset.HoldoutOptions) { options.MinimumHoldoutImages-- }},
		{name: "weak exact accuracy", mutate: func(options *dataset.HoldoutOptions) { options.MinimumExactStringAccuracy -= 0.001 }},
		{name: "weak character accuracy", mutate: func(options *dataset.HoldoutOptions) { options.MinimumCharacterAccuracy -= 0.001 }},
		{name: "nonzero abstention", mutate: func(options *dataset.HoldoutOptions) { options.MaximumAbstentionRate = 0.001 }},
		{name: "negative abstention", mutate: func(options *dataset.HoldoutOptions) { options.MaximumAbstentionRate = -0.001 }},
		{name: "nan exact", mutate: func(options *dataset.HoldoutOptions) { options.MinimumExactStringAccuracy = math.NaN() }},
		{name: "infinite character", mutate: func(options *dataset.HoldoutOptions) { options.MinimumCharacterAccuracy = math.Inf(1) }},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			candidate := valid
			test.mutate(&candidate)
			if err := validateProductionHoldoutOptions(candidate); err == nil {
				t.Fatal("weak or invalid promotion gate was accepted")
			}
		})
	}
}

func newTestLabelServer(t *testing.T) (*server, dataset.Image) {
	t.Helper()
	store, err := dataset.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	profile := captcha.LegacyProfile()
	canvas := image.NewGray(image.Rect(0, 0, profile.Width, profile.Height))
	var encoded bytes.Buffer
	if err := png.Encode(&encoded, canvas); err != nil {
		t.Fatal(err)
	}
	stored, err := store.AddImage(tci.SiteInternet, bytes.NewReader(encoded.Bytes()), time.Date(2026, 7, 20, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	return &server{store: store, csrf: "test-token", tmpl: template.Must(template.New("index").Parse(indexHTML))}, stored
}

func labelRequest(t *testing.T, server *server, stored dataset.Image, label string) *http.Request {
	t.Helper()
	body, err := json.Marshal(map[string]string{
		"site": string(stored.Site), "sha256": stored.SHA256, "file": stored.File, "label": label,
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/labels", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", server.csrf)
	request.Header.Set("Origin", "http://127.0.0.1")
	return request
}
