package dataset

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	tci "github.com/atomicdeploy/tci-captcha"
	"github.com/atomicdeploy/tci-captcha/captcha"
)

func TestLoadEvaluationJSONReaderIsBoundedAndStrict(t *testing.T) {
	t.Parallel()
	_, report := productionEvaluationFixture(t)
	valid, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		data []byte
	}{
		{name: "empty"},
		{name: "malformed", data: []byte(`{"schema":`)},
		{name: "unknown field", data: append(append([]byte(nil), valid[:len(valid)-1]...), []byte(`,"unexpected":true}`)...)},
		{name: "trailing value", data: append(append([]byte(nil), valid...), []byte(` {}`)...)},
		{name: "oversized", data: make([]byte, maxEvaluationBytes+1)},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if loaded, err := LoadEvaluationJSONReader(bytes.NewReader(test.data)); err == nil || loaded != nil {
				t.Fatalf("LoadEvaluationJSONReader = %+v, %v; want rejection", loaded, err)
			}
		})
	}
	if loaded, err := LoadEvaluationJSONReader(nil); err == nil || loaded != nil {
		t.Fatalf("nil reader = %+v, %v; want rejection", loaded, err)
	}

	unsupported := cloneEvaluationReport(t, report)
	unsupported.Schema++
	unsupportedJSON, err := json.Marshal(unsupported)
	if err != nil {
		t.Fatal(err)
	}
	if loaded, err := LoadEvaluationJSONReader(bytes.NewReader(unsupportedJSON)); err == nil || loaded != nil {
		t.Fatalf("unsupported version = %+v, %v; want rejection", loaded, err)
	}

	loaded, err := LoadEvaluationJSONReader(bytes.NewReader(valid))
	if err != nil {
		t.Fatalf("load valid evaluation: %v", err)
	}
	if loaded.ModelID != report.ModelID || !loaded.Passed {
		t.Fatalf("loaded report = %+v", loaded)
	}
}

func TestExportedModelReloadRetainsEvaluationBinding(t *testing.T) {
	t.Parallel()
	model, report := productionEvaluationFixture(t)
	var encoded bytes.Buffer
	if err := WriteModelJSON(&encoded, model); err != nil {
		t.Fatal(err)
	}
	loaded, err := captcha.LoadModelJSONReader(bytes.NewReader(encoded.Bytes()))
	if err != nil {
		t.Fatalf("reload model: %v", err)
	}
	if err := ValidateModelEvaluationBundle(loaded, &report); err != nil {
		t.Fatalf("reloaded exported model lost report binding: %v", err)
	}
}

func TestValidateModelEvaluationBundleRequiresExactProductionPair(t *testing.T) {
	t.Parallel()
	model, report := productionEvaluationFixture(t)
	if err := ValidateModelEvaluationBundle(model, &report); err != nil {
		t.Fatalf("valid production bundle: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*EvaluationReport)
	}{
		{
			name: "different model id",
			mutate: func(candidate *EvaluationReport) {
				candidate.ModelID = "different-model"
			},
		},
		{
			name: "different model digest",
			mutate: func(candidate *EvaluationReport) {
				candidate.ModelSHA256 = strings.Repeat("f", 64)
			},
		},
		{
			name: "failed report",
			mutate: func(candidate *EvaluationReport) {
				metrics := candidate.Profiles[candidate.Profile.Name]
				metrics.ExactMatches--
				metrics.ExactStringAccuracy = ratio(metrics.ExactMatches, metrics.Images)
				candidate.Profiles[candidate.Profile.Name] = metrics
				candidate.Thresholds.MinimumExactStringAccuracy = 1
				candidate.Passed = false
			},
		},
		{
			name: "weak report policy",
			mutate: func(candidate *EvaluationReport) {
				candidate.Thresholds.MinimumHoldoutImages = 1
				candidate.Thresholds.MinimumExactStringAccuracy = 0.5
				candidate.Thresholds.MinimumCharacterAccuracy = 0.5
			},
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			candidate := cloneEvaluationReport(t, report)
			test.mutate(&candidate)
			if err := candidate.Validate(); err != nil {
				t.Fatalf("test report should be internally consistent: %v", err)
			}
			if err := ValidateModelEvaluationBundle(model, &candidate); err == nil {
				t.Fatal("non-production bundle was accepted")
			}
		})
	}
	if err := ValidateModelEvaluationBundle(model, nil); err == nil {
		t.Fatal("nil report was accepted")
	}

	different := *model
	different.MinMargin += 0.001
	if err := ValidateModelEvaluationBundle(&different, &report); err == nil {
		t.Fatal("different model bytes were accepted")
	}
}

func TestExportValidatedBundleRejectsWeakGateBeforePublishing(t *testing.T) {
	t.Parallel()
	model, report := productionEvaluationFixture(t)
	report.Thresholds.MinimumHoldoutImages = 1
	report.Thresholds.MinimumExactStringAccuracy = 0.5
	report.Thresholds.MinimumCharacterAccuracy = 0.5
	if err := report.Validate(); err != nil {
		t.Fatalf("weak report should remain internally consistent: %v", err)
	}
	directory := t.TempDir()
	modelPath := filepath.Join(directory, "model.json")
	reportPath := filepath.Join(directory, "model.json.evaluation.json")
	if err := ExportValidatedBundle(modelPath, reportPath, model, report); err == nil {
		t.Fatal("weak-gate bundle was exported")
	}
	for _, path := range []string{modelPath, reportPath} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("rejected export published %s: %v", filepath.Base(path), err)
		}
	}
}

func productionEvaluationFixture(t *testing.T) (*captcha.Model, EvaluationReport) {
	t.Helper()
	profile := captcha.LegacyProfile()
	templates := make([]captcha.GlyphTemplate, 0, len(profile.Charset))
	for _, label := range profile.Charset {
		// Deliberately not unit-normalized: loading must preserve canonical
		// artifact values so its evaluation SHA remains valid after a round trip.
		templates = append(templates, captcha.GlyphTemplate{Label: string(label), Features: []float64{0.1, 0.2}})
	}
	model := &captcha.Model{
		FormatVersion: captcha.ModelFormatVersion,
		ID:            "production-fixture",
		Profile:       profile,
		FeatureWidth:  2,
		FeatureHeight: 1,
		Preprocess:    captcha.DefaultPreprocessConfig(),
		MinMargin:     0.02,
		Templates:     templates,
	}
	seed := "production-fixture-seed"
	var training, holdout []string
	for index := 0; len(training) < 1 || len(holdout) < ProductionMinimumHoldoutImages; index++ {
		digestBytes := sha256.Sum256([]byte("evaluation-fixture-" + strconv.Itoa(index)))
		digest := hex.EncodeToString(digestBytes[:])
		if holdoutBucket(tci.SiteInternet, digest, seed) < defaultHoldoutPercent {
			if len(holdout) < ProductionMinimumHoldoutImages {
				holdout = append(holdout, digest)
			}
		} else if len(training) < 1 {
			training = append(training, digest)
		}
	}
	sort.Strings(training)
	sort.Strings(holdout)
	modelSHA256, err := modelDigest(model)
	if err != nil {
		t.Fatal(err)
	}
	profileSHA256, err := profileDigest(profile)
	if err != nil {
		t.Fatal(err)
	}
	images := len(holdout)
	characters := images * profile.MinLength
	report := EvaluationReport{
		Schema:        EvaluationSchemaVersion,
		Site:          tci.SiteInternet,
		Profile:       profile,
		ProfileSHA256: profileSHA256,
		ModelID:       model.ID,
		ModelSHA256:   modelSHA256,
		Split: DigestSplit{
			Algorithm:         "sha256-percent-v1",
			Seed:              seed,
			HoldoutPercent:    defaultHoldoutPercent,
			GroundTruthSHA256: strings.Repeat("a", 64),
			TrainingDigests:   training,
			HoldoutDigests:    holdout,
		},
		Thresholds: EvaluationThresholds{
			MinimumHoldoutImages:       ProductionMinimumHoldoutImages,
			MinimumExactStringAccuracy: ProductionMinimumExactStringAccuracy,
			MinimumCharacterAccuracy:   ProductionMinimumCharacterAccuracy,
			MaximumAbstentionRate:      ProductionMaximumAbstentionRate,
		},
		Profiles: map[string]ProfileEvaluation{
			profile.Name: {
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
		t.Fatalf("invalid production fixture: %v", err)
	}
	return model, report
}

func cloneEvaluationReport(t *testing.T, report EvaluationReport) EvaluationReport {
	t.Helper()
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	var clone EvaluationReport
	if err := json.Unmarshal(encoded, &clone); err != nil {
		t.Fatal(err)
	}
	return clone
}
