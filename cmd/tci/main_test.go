package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/png"
	"io"
	"os"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	tci "github.com/atomicdeploy/tci-captcha"
	"github.com/atomicdeploy/tci-captcha/captcha"
	"github.com/atomicdeploy/tci-captcha/dataset"
)

func TestParseSelection(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		input   string
		count   int
		want    int
		wantErr bool
	}{
		{name: "first", input: "1", count: 3, want: 0},
		{name: "trimmed", input: " 3 ", count: 3, want: 2},
		{name: "empty", input: "", count: 3, wantErr: true},
		{name: "zero", input: "0", count: 3, wantErr: true},
		{name: "too large", input: "4", count: 3, wantErr: true},
		{name: "suffix", input: "1yes", count: 3, wantErr: true},
		{name: "sign", input: "+1", count: 3, wantErr: true},
		{name: "no offers", input: "1", count: 0, wantErr: true},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			got, err := parseSelection(test.input, test.count)
			if (err != nil) != test.wantErr {
				t.Fatalf("parseSelection error = %v, wantErr %v", err, test.wantErr)
			}
			if err == nil && got != test.want {
				t.Fatalf("parseSelection = %d, want %d", got, test.want)
			}
		})
	}
}

func TestConfirmationMatchesOnlyCompleteExactDigest(t *testing.T) {
	t.Parallel()
	digest := "v1-0123456789abcdef"
	if !confirmationMatches(digest, digest) {
		t.Fatal("exact digest did not match")
	}
	for _, value := range []string{"", "v1-0123456789abcde", digest + "x", " " + digest, digest + " ", strings.ToUpper(digest)} {
		if confirmationMatches(value, digest) {
			t.Fatalf("non-exact digest %q matched", value)
		}
	}
}

func TestCaptchaCommandRequiresExplicitFiniteScore(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		args    []string
		wantErr bool
	}{
		{name: "missing", args: []string{"--site", "internet", "--captcha-command", "solver"}, wantErr: true},
		{name: "minimum valid", args: []string{"--site", "internet", "--captcha-command", "solver", "--captcha-score", "0.995"}},
		{name: "below validated minimum", args: []string{"--site", "internet", "--captcha-command", "solver", "--captcha-score", "0.994"}, wantErr: true},
		{name: "zero explicit", args: []string{"--site", "internet", "--captcha-command", "solver", "--captcha-score", "0"}, wantErr: true},
		{name: "too high", args: []string{"--site", "internet", "--captcha-command", "solver", "--captcha-score", "1.1"}, wantErr: true},
		{name: "nan", args: []string{"--site", "internet", "--captcha-command", "solver", "--captcha-score", "NaN"}, wantErr: true},
		{name: "manual cannot claim score", args: []string{"--site", "internet", "--captcha-score", "0.9"}, wantErr: true},
		{name: "manual cannot set command timeout", args: []string{"--site", "internet", "--captcha-timeout", "10s"}, wantErr: true},
		{name: "manual dataset", args: []string{"--site", "internet", "--dataset-dir", "labels"}},
		{name: "command cannot store manual dataset", args: []string{"--site", "internet", "--captcha-command", "solver", "--captcha-score", "0.995", "--dataset-dir", "labels"}, wantErr: true},
		{name: "model", args: []string{"--site", "internet", "--captcha-model", "model.json"}},
		{name: "model explicit evaluation", args: []string{"--site", "internet", "--captcha-model", "model.json", "--captcha-evaluation", "report.json"}},
		{name: "empty model", args: []string{"--site", "internet", "--captcha-model", " "}, wantErr: true},
		{name: "empty evaluation", args: []string{"--site", "internet", "--captcha-model", "model.json", "--captcha-evaluation", " "}, wantErr: true},
		{name: "evaluation requires model", args: []string{"--site", "internet", "--captcha-evaluation", "report.json"}, wantErr: true},
		{name: "evaluation cannot use command", args: []string{"--site", "internet", "--captcha-evaluation", "report.json", "--captcha-command", "solver", "--captcha-score", "0.995"}, wantErr: true},
		{name: "model cannot use command", args: []string{"--site", "internet", "--captcha-model", "model.json", "--captcha-command", "solver", "--captcha-score", "0.995"}, wantErr: true},
		{name: "model cannot use command argument", args: []string{"--site", "internet", "--captcha-model", "model.json", "--captcha-arg", "{image}"}, wantErr: true},
		{name: "model cannot claim command score", args: []string{"--site", "internet", "--captcha-model", "model.json", "--captcha-score", "0.995"}, wantErr: true},
		{name: "model cannot set command timeout", args: []string{"--site", "internet", "--captcha-model", "model.json", "--captcha-timeout", "10s"}, wantErr: true},
		{name: "model cannot store manual dataset", args: []string{"--site", "internet", "--captcha-model", "model.json", "--dataset-dir", "labels"}, wantErr: true},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			var errorsOutput bytes.Buffer
			options, err := parseCommandOptions("usage", test.args, &errorsOutput)
			if (err != nil) != test.wantErr {
				t.Fatalf("parseCommandOptions error = %v, wantErr %v", err, test.wantErr)
			}
			if err == nil && options.captchaCommand != "" && options.captchaScore < 0 {
				t.Fatalf("captcha score = %v", options.captchaScore)
			}
		})
	}
}

func TestInvalidCaptchaModelsStopBeforePortalConstruction(t *testing.T) {
	t.Parallel()
	wrongSitePath := writeTestBundle(t, testCLIModel(captcha.FTTHProfile()))
	malformedPath := writeTestBytes(t, []byte(`{"format_version":`))
	oversizedPath := writeTestBytes(t, nil)
	oversized, err := os.OpenFile(oversizedPath, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := oversized.Truncate((16 << 20) + 1); err != nil {
		_ = oversized.Close()
		t.Fatal(err)
	}
	if err := oversized.Close(); err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name string
		path string
	}{
		{name: "malformed", path: malformedPath},
		{name: "oversized", path: oversizedPath},
		{name: "wrong site", path: wrongSitePath},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			factoryCalls := 0
			deps := dependencies{
				newPortal: func(tci.Site, captcha.Profile, captcha.Solver) (tci.Portal, error) {
					factoryCalls++
					return newFakePortal(), nil
				},
			}
			var output bytes.Buffer
			err := execute(
				context.Background(),
				[]string{"usage", "--site", "internet", "--captcha-model", test.path},
				&fakeUI{interactive: true},
				&output,
				&output,
				deps,
			)
			if err == nil {
				t.Fatal("invalid model was accepted")
			}
			if factoryCalls != 0 {
				t.Fatalf("portal factory calls = %d, want zero", factoryCalls)
			}
		})
	}
}

func TestInvalidCaptchaEvaluationsStopBeforePortalConstruction(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		prepare func(*testing.T, string, dataset.EvaluationReport)
	}{
		{name: "missing", prepare: func(*testing.T, string, dataset.EvaluationReport) {}},
		{name: "malformed", prepare: func(t *testing.T, path string, _ dataset.EvaluationReport) {
			if err := os.WriteFile(path, []byte(`{"schema":`), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "oversized", prepare: func(t *testing.T, path string, _ dataset.EvaluationReport) {
			file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			if err := file.Truncate((16 << 20) + 1); err != nil {
				_ = file.Close()
				t.Fatal(err)
			}
			if err := file.Close(); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "mismatched", prepare: func(t *testing.T, path string, report dataset.EvaluationReport) {
			report.ModelID = "different-model"
			writeTestEvaluation(t, path, report)
		}},
		{name: "failed", prepare: func(t *testing.T, path string, report dataset.EvaluationReport) {
			metrics := report.Profiles[report.Profile.Name]
			metrics.ExactMatches--
			metrics.ExactStringAccuracy = float64(metrics.ExactMatches) / float64(metrics.Images)
			report.Profiles[report.Profile.Name] = metrics
			report.Thresholds.MinimumExactStringAccuracy = 1
			report.Passed = false
			writeTestEvaluation(t, path, report)
		}},
		{name: "weak gates", prepare: func(t *testing.T, path string, report dataset.EvaluationReport) {
			report.Thresholds.MinimumHoldoutImages = 1
			report.Thresholds.MinimumExactStringAccuracy = 0.5
			report.Thresholds.MinimumCharacterAccuracy = 0.5
			writeTestEvaluation(t, path, report)
		}},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			model := testCLIModel(customLegacyCLIProfile())
			modelPath := writeTestModel(t, model)
			evaluationPath := modelPath + ".evaluation.json"
			test.prepare(t, evaluationPath, testEvaluationReport(t, model))
			factoryCalls := 0
			deps := dependencies{
				newPortal: func(tci.Site, captcha.Profile, captcha.Solver) (tci.Portal, error) {
					factoryCalls++
					return newFakePortal(), nil
				},
			}
			var output bytes.Buffer
			err := execute(
				context.Background(),
				[]string{"usage", "--site", "internet", "--captcha-model", modelPath},
				&fakeUI{interactive: true},
				&output,
				&output,
				deps,
			)
			if err == nil {
				t.Fatal("invalid evaluation report was accepted")
			}
			if factoryCalls != 0 {
				t.Fatalf("portal factory calls = %d, want zero", factoryCalls)
			}
		})
	}
}

func TestCaptchaModelProfilePropagatesToPortalFactory(t *testing.T) {
	t.Parallel()
	profile := customLegacyCLIProfile()
	path := writeTestBundle(t, testCLIModel(profile))
	factoryCalls := 0
	deps := dependencies{
		newPortal: func(site tci.Site, gotProfile captcha.Profile, solver captcha.Solver) (tci.Portal, error) {
			factoryCalls++
			if site != tci.SiteInternet || gotProfile != profile {
				t.Fatalf("site/profile = %s / %+v", site, gotProfile)
			}
			if _, ok := solver.(*captcha.ModelSolver); !ok {
				t.Fatalf("solver = %T, want *captcha.ModelSolver", solver)
			}
			return newFakePortal(), nil
		},
	}
	ui := &fakeUI{interactive: true, lines: []string{"subscriber"}, secrets: [][]byte{[]byte("password")}}
	var output bytes.Buffer
	if err := execute(context.Background(), []string{"usage", "--site", "internet", "--captcha-model", path}, ui, &output, &output, deps); err != nil {
		t.Fatalf("execute: %v", err)
	}
	if factoryCalls != 1 {
		t.Fatalf("portal factory calls = %d, want one", factoryCalls)
	}
}

func TestDefaultPortalFactoryAcceptsCustomModelProfileBeforeNetwork(t *testing.T) {
	t.Parallel()
	profile := customLegacyCLIProfile()
	path := writeTestBundle(t, testCLIModel(profile))
	solver, loadedProfile, capture, err := configuredSolver(
		commandOptions{site: tci.SiteInternet, captchaModel: path},
		nil,
		io.Discard,
		nil,
	)
	if err != nil {
		t.Fatalf("configuredSolver: %v", err)
	}
	if loadedProfile != profile || capture != nil {
		t.Fatalf("loaded profile/capture = %+v / %v", loadedProfile, capture)
	}
	portal, err := defaultDependencies().newPortal(tci.SiteInternet, loadedProfile, solver)
	if err != nil {
		t.Fatalf("construct portal before network: %v", err)
	}
	if portal == nil {
		t.Fatal("portal factory returned nil")
	}
}

func TestDefaultPortalFactoryRejectsModelAlteredFixedContractBeforeNetwork(t *testing.T) {
	t.Parallel()
	mutations := []struct {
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
		{name: "image_bytes", mutate: func(profile *captcha.Profile) { profile.MaxImageBytes++ }},
		{name: "pixel_budget", mutate: func(profile *captcha.Profile) { profile.MaxPixels++ }},
	}
	for _, site := range []tci.Site{tci.SiteInternet, tci.SiteFTTH} {
		site := site
		for _, mutation := range mutations {
			mutation := mutation
			t.Run(string(site)+"/"+mutation.name, func(t *testing.T) {
				profile, err := profileForSite(site)
				if err != nil {
					t.Fatal(err)
				}
				mutation.mutate(&profile)
				if err := profile.Validate(); err != nil {
					t.Fatalf("malicious profile should remain internally valid: %v", err)
				}
				path := writeTestBundle(t, testCLIModel(profile))
				solver, loadedProfile, capture, err := configuredSolver(
					commandOptions{site: site, captchaModel: path},
					nil,
					io.Discard,
					nil,
				)
				if err != nil {
					t.Fatalf("load internally valid malicious model: %v", err)
				}
				if loadedProfile != profile || capture != nil {
					t.Fatalf("loaded profile/capture = %+v / %v", loadedProfile, capture)
				}
				portal, err := defaultDependencies().newPortal(site, loadedProfile, solver)
				if portal != nil || !errors.Is(err, captcha.ErrInvalidProfile) {
					t.Fatalf("portal/error = %T / %v, want nil / ErrInvalidProfile", portal, err)
				}
			})
		}
	}
}

func customLegacyCLIProfile() captcha.Profile {
	profile := captcha.LegacyProfile()
	profile.MinLength = 4
	profile.MaxLength = 8
	profile.Charset = "0123456789abcdef"
	profile.CasePolicy = captcha.CasePolicyASCIILower
	profile.MinScore = 0.97
	return profile
}

func testCLIModel(profile captcha.Profile) *captcha.Model {
	templates := make([]captcha.GlyphTemplate, 0, len([]rune(profile.Charset)))
	for _, label := range profile.Charset {
		templates = append(templates, captcha.GlyphTemplate{Label: string(label), Features: []float64{1}})
	}
	return &captcha.Model{
		FormatVersion: captcha.ModelFormatVersion,
		ID:            "cli-test-model",
		Profile:       profile,
		FeatureWidth:  1,
		FeatureHeight: 1,
		Preprocess:    captcha.DefaultPreprocessConfig(),
		MinMargin:     0.02,
		Templates:     templates,
	}
}

func writeTestModel(t *testing.T, model *captcha.Model) string {
	t.Helper()
	encoded, err := json.Marshal(model)
	if err != nil {
		t.Fatal(err)
	}
	return writeTestBytes(t, encoded)
}

func writeTestBundle(t *testing.T, model *captcha.Model) string {
	t.Helper()
	path := writeTestModel(t, model)
	report := testEvaluationReport(t, model)
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".evaluation.json", encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeTestEvaluation(t *testing.T, path string, report dataset.EvaluationReport) {
	t.Helper()
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
}

func testEvaluationReport(t *testing.T, model *captcha.Model) dataset.EvaluationReport {
	t.Helper()
	site := tci.SiteInternet
	if model.Profile.Name == captcha.FTTHProfileName {
		site = tci.SiteFTTH
	}
	seed := "cli-production-fixture"
	var training, holdout []string
	for index := 0; len(training) < 1 || len(holdout) < dataset.ProductionMinimumHoldoutImages; index++ {
		digestBytes := sha256.Sum256([]byte(fmt.Sprintf("cli-evaluation-fixture-%d", index)))
		digest := hex.EncodeToString(digestBytes[:])
		if testHoldoutBucket(site, digest, seed) < 20 {
			if len(holdout) < dataset.ProductionMinimumHoldoutImages {
				holdout = append(holdout, digest)
			}
		} else if len(training) < 1 {
			training = append(training, digest)
		}
	}
	sort.Strings(training)
	sort.Strings(holdout)
	var modelJSON bytes.Buffer
	if err := dataset.WriteModelJSON(&modelJSON, model); err != nil {
		t.Fatal(err)
	}
	modelDigest := sha256.Sum256(modelJSON.Bytes())
	profileJSON, err := json.Marshal(model.Profile)
	if err != nil {
		t.Fatal(err)
	}
	profileDigest := sha256.Sum256(profileJSON)
	images := len(holdout)
	characters := images * model.Profile.MinLength
	report := dataset.EvaluationReport{
		Schema:        dataset.EvaluationSchemaVersion,
		Site:          site,
		Profile:       model.Profile,
		ProfileSHA256: hex.EncodeToString(profileDigest[:]),
		ModelID:       model.ID,
		ModelSHA256:   hex.EncodeToString(modelDigest[:]),
		Split: dataset.DigestSplit{
			Algorithm:         "sha256-percent-v1",
			Seed:              seed,
			HoldoutPercent:    20,
			GroundTruthSHA256: strings.Repeat("a", 64),
			TrainingDigests:   training,
			HoldoutDigests:    holdout,
		},
		Thresholds: dataset.EvaluationThresholds{
			MinimumHoldoutImages:       dataset.ProductionMinimumHoldoutImages,
			MinimumExactStringAccuracy: dataset.ProductionMinimumExactStringAccuracy,
			MinimumCharacterAccuracy:   dataset.ProductionMinimumCharacterAccuracy,
			MaximumAbstentionRate:      dataset.ProductionMaximumAbstentionRate,
		},
		Profiles: map[string]dataset.ProfileEvaluation{
			model.Profile.Name: {
				Images:              images,
				Accepted:            images,
				ExactMatches:        images,
				ExactStringAccuracy: 1,
				Characters:          characters,
				CharacterMatches:    characters,
				CharacterAccuracy:   1,
			},
		},
		Passed: true,
	}
	if err := report.Validate(); err != nil {
		t.Fatalf("test evaluation report: %v", err)
	}
	return report
}

func testHoldoutBucket(site tci.Site, digest, seed string) int {
	hash := sha256.New()
	_, _ = io.WriteString(hash, "tci-captcha-holdout\x00")
	_, _ = io.WriteString(hash, string(site))
	_, _ = io.WriteString(hash, "\x00")
	_, _ = io.WriteString(hash, seed)
	_, _ = io.WriteString(hash, "\x00")
	_, _ = io.WriteString(hash, digest)
	return int(binary.BigEndian.Uint64(hash.Sum(nil)[:8]) % 100)
}

func writeTestBytes(t *testing.T, value []byte) string {
	t.Helper()
	path := t.TempDir() + string(os.PathSeparator) + "model.json"
	if err := os.WriteFile(path, value, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestOrderRequiresExactInteractiveDigest(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name         string
		confirmation string
		wantErr      error
		wantConfirms int
	}{
		{name: "mismatch never submits", confirmation: "wrong", wantErr: errConfirmationMismatch},
		{name: "exact submits once", confirmation: "digest-full-value", wantConfirms: 1},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			portal := newFakePortal()
			password := []byte("not-on-argv")
			ui := &fakeUI{
				interactive: true,
				lines:       []string{"subscriber", "1", test.confirmation},
				secrets:     [][]byte{password},
			}
			var output bytes.Buffer
			deps := dependencies{
				newPortal: func(site tci.Site, profile captcha.Profile, solver captcha.Solver) (tci.Portal, error) {
					if site != tci.SiteFTTH || profile != captcha.FTTHProfile() || solver == nil {
						t.Fatalf("unexpected factory arguments: site=%s profile=%+v solver=%T", site, profile, solver)
					}
					return portal, nil
				},
				openImage: func(string) error { return errors.New("not used") },
			}
			err := execute(context.Background(), []string{"order", "--site", "myftth"}, ui, &output, &output, deps)
			if test.wantErr != nil {
				if !errors.Is(err, test.wantErr) {
					t.Fatalf("execute error = %v, want %v", err, test.wantErr)
				}
			} else if err != nil {
				t.Fatalf("execute: %v", err)
			}
			if portal.confirmCalls != test.wantConfirms {
				t.Fatalf("ConfirmPurchase calls = %d, want %d", portal.confirmCalls, test.wantConfirms)
			}
			if portal.prepareCalls != 1 {
				t.Fatalf("PreparePurchase calls = %d, want 1", portal.prepareCalls)
			}
			for index, value := range password {
				if value != 0 {
					t.Fatalf("password byte %d was not cleared", index)
				}
			}
			if !strings.Contains(output.String(), "Confirmation digest: digest-full-value") {
				t.Fatal("exact quote digest was not printed")
			}
		})
	}
}

func TestNoninteractiveInputStopsBeforePortalConstruction(t *testing.T) {
	t.Parallel()
	var constructed bool
	deps := dependencies{
		newPortal: func(tci.Site, captcha.Profile, captcha.Solver) (tci.Portal, error) {
			constructed = true
			return newFakePortal(), nil
		},
	}
	var output bytes.Buffer
	err := execute(context.Background(), []string{"usage", "--site", "internet"}, &fakeUI{}, &output, &output, deps)
	if !errors.Is(err, errInteractiveRequired) {
		t.Fatalf("execute error = %v, want interactive requirement", err)
	}
	if constructed {
		t.Fatal("portal was constructed for noninteractive input")
	}
}

func TestPasswordFlagIsRejectedWithoutEchoingValue(t *testing.T) {
	t.Parallel()
	const secret = "should-never-appear"
	var output bytes.Buffer
	err := execute(
		context.Background(),
		[]string{"usage", "--site", "internet", "--password=" + secret},
		&fakeUI{interactive: true},
		&output,
		&output,
		dependencies{},
	)
	if err == nil {
		t.Fatal("password flag was accepted")
	}
	if strings.Contains(output.String(), secret) || strings.Contains(err.Error(), secret) {
		t.Fatal("rejected password value was echoed")
	}
}

func TestTemporaryCaptchaIsPrivateAndRemoved(t *testing.T) {
	t.Parallel()
	path, cleanup, err := writeTemporaryCaptcha(captcha.Challenge{Image: []byte("png-data"), ContentType: "image/png"})
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		_ = cleanup()
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		_ = cleanup()
		t.Fatalf("temporary CAPTCHA mode = %o, want no group/other permissions", info.Mode().Perm())
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		_ = cleanup()
		t.Fatal(err)
	}
	if string(payload) != "png-data" {
		_ = cleanup()
		t.Fatalf("temporary CAPTCHA payload = %q", payload)
	}
	if err := cleanup(); err != nil {
		t.Fatalf("cleanup temporary CAPTCHA: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("temporary CAPTCHA still exists: %v", err)
	}
}

func TestManualDatasetOptInStoresFullImageLabel(t *testing.T) {
	t.Parallel()
	encoded := legacyTestPNG(t)
	store, err := dataset.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ui := &fakeUI{interactive: true, lines: []string{"۱۲۳۴۵"}}
	var output bytes.Buffer
	capture := newManualDatasetCapture(store)
	solver := newManualCaptchaSolver(ui, &output, func(string) error { return nil }, capture)
	result, err := solver.Solve(context.Background(), captcha.Challenge{
		Site:        tci.SiteInternet,
		Image:       encoded,
		ContentType: "image/png",
		Profile:     captcha.LegacyProfile(),
	})
	if err != nil {
		t.Fatalf("Solve: %v", err)
	}
	if result.Text != "12345" {
		t.Fatalf("result text = %q", result.Text)
	}
	records, err := store.Records()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 0 {
		t.Fatalf("label was persisted before login success: %+v", records)
	}
	if err := capture.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	records, err = store.Records()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].Site != tci.SiteInternet || records[0].LabelASCII != "12345" || records[0].Source != "tci-cli-manual" {
		t.Fatalf("unexpected dataset records: %+v", records)
	}
	if !strings.Contains(output.String(), "staged in memory") {
		t.Fatal("deferred persistence was not reported")
	}
}

func TestRejectedLoginDiscardsStagedDatasetLabel(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	portal := &rejectingCaptchaPortal{fakePortal: newFakePortal(), image: legacyTestPNG(t)}
	ui := &fakeUI{
		interactive: true,
		lines:       []string{"subscriber", "12345"},
		secrets:     [][]byte{[]byte("password")},
	}
	var output bytes.Buffer
	deps := dependencies{
		newPortal: func(site tci.Site, profile captcha.Profile, solver captcha.Solver) (tci.Portal, error) {
			if site != tci.SiteInternet || profile != captcha.LegacyProfile() {
				t.Fatalf("site = %s, profile = %+v", site, profile)
			}
			portal.solver = solver
			return portal, nil
		},
		openImage: func(string) error { return nil },
	}
	err := execute(context.Background(), []string{"usage", "--site", "internet", "--dataset-dir", root}, ui, &output, &output, deps)
	if !errors.Is(err, tci.ErrCaptchaRejected) {
		t.Fatalf("execute error = %v, want ErrCaptchaRejected", err)
	}
	store, err := dataset.New(root)
	if err != nil {
		t.Fatal(err)
	}
	records, err := store.Records()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 0 {
		t.Fatalf("rejected CAPTCHA poisoned dataset: %+v", records)
	}
}

func legacyTestPNG(t *testing.T) []byte {
	t.Helper()
	var encoded bytes.Buffer
	if err := png.Encode(&encoded, image.NewGray(image.Rect(0, 0, 306, 64))); err != nil {
		t.Fatal(err)
	}
	return encoded.Bytes()
}

type fakeUI struct {
	interactive bool
	lines       []string
	secrets     [][]byte
}

func (ui *fakeUI) Interactive() bool { return ui.interactive }

func (ui *fakeUI) ReadLine(string) (string, error) {
	if len(ui.lines) == 0 {
		return "", errors.New("no fake line available")
	}
	value := ui.lines[0]
	ui.lines = ui.lines[1:]
	return value, nil
}

func (ui *fakeUI) ReadSecret(string) ([]byte, error) {
	if len(ui.secrets) == 0 {
		return nil, errors.New("no fake secret available")
	}
	value := ui.secrets[0]
	ui.secrets = ui.secrets[1:]
	return value, nil
}

type fakePortal struct {
	quote        tci.Quote
	prepareCalls int
	confirmCalls int
}

type rejectingCaptchaPortal struct {
	*fakePortal
	solver captcha.Solver
	image  []byte
}

func (portal *rejectingCaptchaPortal) Login(ctx context.Context, _ tci.Credentials) error {
	if portal.solver == nil {
		return errors.New("solver was not configured")
	}
	if _, err := portal.solver.Solve(ctx, captcha.Challenge{
		Site:        tci.SiteInternet,
		Image:       portal.image,
		ContentType: "image/png",
		Profile:     captcha.LegacyProfile(),
	}); err != nil {
		return err
	}
	return tci.ErrCaptchaRejected
}

func newFakePortal() *fakePortal {
	now := time.Date(2026, 7, 20, 12, 0, 0, 0, time.UTC)
	offer := tci.Addon{ID: "offer-1", Name: "50 GB package", Volume: "50 GB", Amount: "100000", Currency: "IRT", Description: "extra traffic"}
	return &fakePortal{quote: tci.Quote{
		Site:               tci.SiteFTTH,
		Offer:              offer,
		ConfirmationDigest: "digest-full-value",
		PreparedAt:         now,
		ExpiresAt:          now.Add(5 * time.Minute),
	}}
}

func (portal *fakePortal) Login(context.Context, tci.Credentials) error { return nil }

func (portal *fakePortal) Usage(context.Context) (tci.Usage, error) {
	return tci.Usage{}, nil
}

func (portal *fakePortal) ListAddons(context.Context) ([]tci.Addon, error) {
	return []tci.Addon{portal.quote.Offer}, nil
}

func (portal *fakePortal) PreparePurchase(_ context.Context, id string) (tci.Quote, error) {
	portal.prepareCalls++
	if id != portal.quote.Offer.ID {
		return tci.Quote{}, errors.New("wrong offer")
	}
	return portal.quote, nil
}

func (portal *fakePortal) ConfirmPurchase(_ context.Context, quote tci.Quote, confirmation string) (tci.Receipt, error) {
	portal.confirmCalls++
	if quote != portal.quote || confirmation != portal.quote.ConfirmationDigest {
		return tci.Receipt{}, errors.New("wrong confirmation")
	}
	return tci.Receipt{Site: tci.SiteFTTH, OrderID: "order-1", Status: "accepted", CreatedAt: time.Now()}, nil
}
