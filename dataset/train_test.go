package dataset

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tci "github.com/atomicdeploy/tci-captcha"
	"github.com/atomicdeploy/tci-captcha/captcha"
)

func TestTrainModelAndDeterministicExport(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	data := labeledLegacyFixture(t)
	img, err := store.AddImage(tci.SiteInternet, bytes.NewReader(data), fixedTrainingTime())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Label(img, "01010", "human", fixedTrainingTime()); err != nil {
		t.Fatal(err)
	}
	profile := captcha.LegacyProfile()
	profile.MinLength, profile.MaxLength, profile.Charset = 5, 5, "01"
	options := TrainOptions{Profile: profile, ModelID: "test-trained-v1", FeatureWidth: 12, FeatureHeight: 18}
	model, report, err := store.TrainModel(context.Background(), tci.SiteInternet, options)
	if err != nil {
		t.Fatal(err)
	}
	if report.Images != 1 || report.Templates != 2 || report.TemplatesPerLabel["0"] != 1 || report.TemplatesPerLabel["1"] != 1 {
		t.Fatalf("unexpected training report: %+v", report)
	}
	solver, err := captcha.NewModelSolver(model)
	if err != nil {
		t.Fatal(err)
	}
	result, err := solver.Solve(context.Background(), captcha.Challenge{Site: tci.SiteInternet, Image: data, Profile: profile})
	if err != nil || result.Text != "01010" {
		t.Fatalf("trained Solve() = %+v, %v", result, err)
	}
	var first, second bytes.Buffer
	if err := WriteModelJSON(&first, model); err != nil {
		t.Fatal(err)
	}
	if err := WriteModelJSON(&second, model); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.Bytes(), second.Bytes()) {
		t.Fatal("model JSON export is not deterministic")
	}
	loaded, err := captcha.LoadModelJSON(first.Bytes())
	if err != nil || loaded.ID != model.ID || loaded.Profile != profile || loaded.FormatVersion != captcha.ModelFormatVersion {
		t.Fatalf("LoadModelJSON() = %+v, %v", loaded, err)
	}
	path := filepath.Join(t.TempDir(), "model.json")
	if err := ExportModelJSON(path, model); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Size() == 0 {
		t.Fatalf("exported model stat = %+v, %v", info, err)
	}
	if err := ExportModelJSON(path, model); err == nil {
		t.Fatal("model export overwrote an existing file")
	}
}

func TestTrainModelRequiresCompleteCoverage(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	data := labeledLegacyFixture(t)
	img, err := store.AddImage(tci.SiteInternet, bytes.NewReader(data), fixedTrainingTime())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Label(img, "01010", "human", fixedTrainingTime()); err != nil {
		t.Fatal(err)
	}
	profile := captcha.LegacyProfile()
	profile.MinLength, profile.MaxLength, profile.Charset = 5, 5, "012"
	_, report, err := store.TrainModel(context.Background(), tci.SiteInternet, TrainOptions{
		Profile: profile, ModelID: "incomplete-v1", FeatureWidth: 12, FeatureHeight: 18,
	})
	if err == nil || report.TemplatesPerLabel["2"] != 0 {
		t.Fatalf("incomplete training = %+v, %v", report, err)
	}
}

func TestTrainingProfileRejectsSiteMismatch(t *testing.T) {
	if _, err := resolveTrainingProfile(tci.SiteInternet, captcha.FTTHProfile()); err == nil {
		t.Fatal("FTTH profile was accepted for the legacy site")
	}
	if _, err := resolveTrainingProfile(tci.SiteFTTH, captcha.LegacyProfile()); err == nil {
		t.Fatal("legacy profile was accepted for the FTTH site")
	}
	wrongDimensions := captcha.LegacyProfile()
	wrongDimensions.Width++
	wrongDimensions.MaxPixels += int64(wrongDimensions.Height)
	if _, err := resolveTrainingProfile(tci.SiteInternet, wrongDimensions); err == nil {
		t.Fatal("same-name profile with a mismatched image contract was accepted")
	}
}

func TestTrainModelRejectsNilContext(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	//lint:ignore SA1012 deliberate nil-context API regression
	if _, _, err := store.TrainModel(nil, tci.SiteInternet, TrainOptions{}); !errors.Is(err, captcha.ErrInvalidContext) {
		t.Fatalf("nil-context error = %v", err)
	}
}

func TestTrainModelRevalidatesBackingImage(t *testing.T) {
	for _, test := range []struct {
		name    string
		content func() []byte
	}{
		{name: "digest mismatch", content: func() []byte { return []byte("tampered") }},
		{name: "oversized", content: func() []byte {
			return make([]byte, captcha.LegacyProfile().MaxImageBytes+1)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			store, err := New(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			img, err := store.AddImage(tci.SiteInternet, bytes.NewReader(labeledLegacyFixture(t)), fixedTrainingTime())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.Label(img, "01010", "human", fixedTrainingTime()); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(store.Root(), filepath.FromSlash(img.File)), test.content(), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := store.TrainModel(context.Background(), tci.SiteInternet, TrainOptions{}); err == nil {
				t.Fatal("training accepted a modified backing image")
			}
		})
	}
}

func TestTrainAndEvaluateUsesDisjointDeterministicDigestSplit(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	first, err := store.AddImage(tci.SiteInternet, bytes.NewReader(labeledLegacyFixtureCompression(t, png.DefaultCompression)), fixedTrainingTime())
	if err != nil {
		t.Fatal(err)
	}
	second, err := store.AddImage(tci.SiteInternet, bytes.NewReader(labeledLegacyFixtureCompression(t, png.BestSpeed)), fixedTrainingTime())
	if err != nil {
		t.Fatal(err)
	}
	if first.SHA256 == second.SHA256 {
		t.Fatal("compression variants unexpectedly have the same digest")
	}
	for _, image := range []Image{first, second} {
		if _, err := store.Label(image, "01010", "human", fixedTrainingTime()); err != nil {
			t.Fatal(err)
		}
	}
	seed := splitSeedSeparating(t, first.SHA256, second.SHA256, 50)
	profile := captcha.LegacyProfile()
	profile.MinLength, profile.MaxLength, profile.Charset = 5, 5, "01"
	trainOptions := TrainOptions{Profile: profile, ModelID: "heldout-v1", FeatureWidth: 12, FeatureHeight: 18}
	holdoutOptions := HoldoutOptions{
		HoldoutPercent: 50, SplitSeed: seed, MinimumHoldoutImages: 1, MinimumExactStringAccuracy: 1,
		MinimumCharacterAccuracy: 1, MaximumAbstentionRate: 0,
	}
	model, training, evaluation, err := store.TrainAndEvaluate(context.Background(), tci.SiteInternet, trainOptions, holdoutOptions)
	if err != nil {
		t.Fatal(err)
	}
	metrics := evaluation.Profiles[captcha.LegacyProfileName]
	if training.Images != 1 || len(evaluation.Split.TrainingDigests) != 1 || len(evaluation.Split.HoldoutDigests) != 1 ||
		metrics.Images != 1 || metrics.ExactStringAccuracy != 1 || metrics.CharacterAccuracy != 1 ||
		metrics.Abstentions != 0 || !evaluation.Passed || model.Profile != profile || evaluation.Profile != profile ||
		evaluation.Schema != EvaluationSchemaVersion {
		t.Fatalf("unexpected train/evaluation reports: %+v / %+v", training, evaluation)
	}
	if evaluation.Split.TrainingDigests[0] == evaluation.Split.HoldoutDigests[0] {
		t.Fatal("an image digest leaked into both partitions")
	}
	_, trainingAgain, evaluationAgain, err := store.TrainAndEvaluate(context.Background(), tci.SiteInternet, trainOptions, holdoutOptions)
	if err != nil {
		t.Fatal(err)
	}
	firstReport, secondReport := new(bytes.Buffer), new(bytes.Buffer)
	if err := WriteEvaluationJSON(firstReport, evaluation); err != nil {
		t.Fatal(err)
	}
	if err := WriteEvaluationJSON(secondReport, evaluationAgain); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(firstReport.Bytes(), secondReport.Bytes()) || training.Images != trainingAgain.Images {
		t.Fatal("digest split or evaluation report is not deterministic")
	}
	tamperedReport := evaluation
	tamperedReport.Split.HoldoutDigests = append([]string(nil), evaluation.Split.HoldoutDigests...)
	tamperedReport.Split.HoldoutDigests[0] = evaluation.Split.TrainingDigests[0]
	if err := tamperedReport.Validate(); err == nil {
		t.Fatal("overlapping evaluation partitions passed validation")
	}
	tamperedProfileReport := evaluation
	tamperedProfileReport.Profile.MinScore -= 0.01
	if err := tamperedProfileReport.Validate(); err == nil {
		t.Fatal("evaluation profile changed without updating its digest")
	}
	swappedReport := evaluation
	swappedReport.Split.TrainingDigests = append([]string(nil), evaluation.Split.HoldoutDigests...)
	swappedReport.Split.HoldoutDigests = append([]string(nil), evaluation.Split.TrainingDigests...)
	if err := swappedReport.Validate(); err == nil {
		t.Fatal("digests swapped between deterministic partitions passed validation")
	}
	reportPath := filepath.Join(t.TempDir(), "evaluation.json")
	if err := ExportEvaluationJSON(reportPath, evaluation); err != nil {
		t.Fatal(err)
	}
	if err := ExportEvaluationJSON(reportPath, evaluation); err == nil {
		t.Fatal("evaluation export overwrote an existing file")
	}
	bundleModel, bundleEvaluation := productionEvaluationFixture(t)
	bundleDir := t.TempDir()
	modelPath := filepath.Join(bundleDir, "model.json")
	bundleReportPath := filepath.Join(bundleDir, "model.evaluation.json")
	if err := ExportValidatedBundle(modelPath, bundleReportPath, bundleModel, bundleEvaluation); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{modelPath, bundleReportPath} {
		if info, err := os.Stat(path); err != nil || info.Size() == 0 {
			t.Fatalf("bundle output %s = %+v, %v", path, info, err)
		}
	}
	blockedDir := t.TempDir()
	blockedModel := filepath.Join(blockedDir, "existing-model.json")
	blockedReport := filepath.Join(blockedDir, "must-not-exist.json")
	if err := os.WriteFile(blockedModel, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ExportValidatedBundle(blockedModel, blockedReport, bundleModel, bundleEvaluation); err == nil {
		t.Fatal("bundle publication replaced an existing model")
	}
	if _, err := os.Stat(blockedReport); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed bundle left an evaluation report: %v", err)
	}
	mismatched := *bundleModel
	mismatched.MinMargin += 0.001
	mismatchDir := t.TempDir()
	mismatchModel := filepath.Join(mismatchDir, "model.json")
	mismatchReport := filepath.Join(mismatchDir, "report.json")
	if err := ExportValidatedBundle(mismatchModel, mismatchReport, &mismatched, bundleEvaluation); err == nil {
		t.Fatal("evaluation report was paired with different model bytes")
	}
	for _, path := range []string{mismatchModel, mismatchReport} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("mismatched bundle created %s: %v", path, err)
		}
	}

	// A solver error on an otherwise valid held-out sample is an abstention,
	// never an accidental partial credit or accepted prediction.
	abstaining := *model
	abstaining.Templates = append([]captcha.GlyphTemplate(nil), model.Templates...)
	abstaining.Templates[1].Features = append([]float64(nil), abstaining.Templates[0].Features...)
	records, err := store.Records()
	if err != nil {
		t.Fatal(err)
	}
	var heldOut Record
	for _, record := range records {
		if record.ImageSHA256 == evaluation.Split.HoldoutDigests[0] {
			heldOut = record
		}
	}
	failed, err := store.evaluateHoldout(context.Background(), tci.SiteInternet, profile, &abstaining, []Record{heldOut}, evaluation.Split, evaluation.Thresholds)
	if !errors.Is(err, ErrEvaluationThreshold) || failed.Profiles[profile.Name].Abstentions != 1 || failed.Passed {
		t.Fatalf("abstaining evaluation = %+v, %v", failed, err)
	}
}

func TestSplitCanonicalizesCaseBeforeGroundTruthAndMetrics(t *testing.T) {
	profile := captcha.FTTHProfile()
	firstDigest := strings.Repeat("0", 64)
	secondDigest := strings.Repeat("1", 64)
	seed := ""
	for index := 0; index < 10_000; index++ {
		candidate := fmt.Sprintf("case-split-%d", index)
		if (holdoutBucket(tci.SiteFTTH, firstDigest, candidate) < 50) !=
			(holdoutBucket(tci.SiteFTTH, secondDigest, candidate) < 50) {
			seed = candidate
			break
		}
	}
	if seed == "" {
		t.Fatal("could not find FTTH split seed")
	}
	records := []Record{
		{Site: tci.SiteFTTH, ImageSHA256: firstDigest, LabelASCII: "ABC123"},
		{Site: tci.SiteFTTH, ImageSHA256: secondDigest, LabelASCII: "ABC123"},
	}
	options, _, err := normalizeHoldoutOptions(HoldoutOptions{HoldoutPercent: 50, SplitSeed: seed})
	if err != nil {
		t.Fatal(err)
	}
	training, holdout, split, err := splitRecords(context.Background(), records, tci.SiteFTTH, profile, options)
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range append(append([]Record(nil), training...), holdout...) {
		if record.LabelASCII != "abc123" {
			t.Fatalf("split retained non-canonical label %q", record.LabelASCII)
		}
	}
	digest, err := groundTruthDigest(profile, training, holdout)
	if err != nil || digest != split.GroundTruthSHA256 {
		t.Fatalf("ground-truth digest = %q, %v; split = %q", digest, err, split.GroundTruthSHA256)
	}
}

func TestTrainAndEvaluateRejectsEmptyPartitionAndInvalidRates(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	//lint:ignore SA1012 deliberate nil-context API regression
	if _, _, _, err := store.TrainAndEvaluate(nil, tci.SiteInternet, TrainOptions{}, HoldoutOptions{}); !errors.Is(err, captcha.ErrInvalidContext) {
		t.Fatalf("nil-context error = %v", err)
	}
	_, thresholds, err := normalizeHoldoutOptions(HoldoutOptions{})
	if err != nil || thresholds.MinimumHoldoutImages != 200 || thresholds.MinimumExactStringAccuracy != 0.995 ||
		thresholds.MinimumCharacterAccuracy != 0.999 || thresholds.MaximumAbstentionRate != 0 {
		t.Fatalf("default holdout policy = %+v, %v", thresholds, err)
	}
	image, err := store.AddImage(tci.SiteInternet, bytes.NewReader(labeledLegacyFixture(t)), fixedTrainingTime())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Label(image, "01010", "human", fixedTrainingTime()); err != nil {
		t.Fatal(err)
	}
	profile := captcha.LegacyProfile()
	profile.MinLength, profile.MaxLength, profile.Charset = 5, 5, "01"
	if _, _, _, err := store.TrainAndEvaluate(context.Background(), tci.SiteInternet, TrainOptions{Profile: profile}, HoldoutOptions{}); err == nil {
		t.Fatal("single-image dataset produced a non-empty train/holdout split")
	}
	if _, _, _, err := store.TrainAndEvaluate(context.Background(), tci.SiteInternet, TrainOptions{Profile: profile}, HoldoutOptions{
		HoldoutPercent: 20, MinimumExactStringAccuracy: math.NaN(),
	}); err == nil {
		t.Fatal("non-finite evaluation threshold was accepted")
	}
}

func labeledLegacyFixture(t *testing.T) []byte {
	return labeledLegacyFixtureCompression(t, png.DefaultCompression)
}

func labeledLegacyFixtureCompression(t *testing.T, compression png.CompressionLevel) []byte {
	t.Helper()
	profile := captcha.LegacyProfile()
	canvas := image.NewNRGBA(image.Rect(0, 0, profile.Width, profile.Height))
	for index := range canvas.Pix {
		canvas.Pix[index] = 255
	}
	ink := color.NRGBA{R: 15, G: 30, B: 90, A: 255}
	for index, character := range "01010" {
		left := 28 + index*50
		if character == '0' {
			for x := left; x < left+18; x++ {
				canvas.SetNRGBA(x, 12, ink)
				canvas.SetNRGBA(x, 49, ink)
			}
			for y := 12; y <= 49; y++ {
				canvas.SetNRGBA(left, y, ink)
				canvas.SetNRGBA(left+17, y, ink)
			}
		} else {
			for y := 12; y <= 49; y++ {
				for x := left + 8; x <= left+10; x++ {
					canvas.SetNRGBA(x, y, ink)
				}
			}
			for x := left + 3; x <= left+15; x++ {
				canvas.SetNRGBA(x, 49, ink)
			}
			canvas.SetNRGBA(left+7, 14, ink)
		}
	}
	var encoded bytes.Buffer
	if err := (&png.Encoder{CompressionLevel: compression}).Encode(&encoded, canvas); err != nil {
		t.Fatal(err)
	}
	return encoded.Bytes()
}

func splitSeedSeparating(t *testing.T, first, second string, percentage int) string {
	t.Helper()
	for index := 0; index < 10_000; index++ {
		seed := fmt.Sprintf("test-split-%d", index)
		firstHeldOut := holdoutBucket(tci.SiteInternet, first, seed) < percentage
		secondHeldOut := holdoutBucket(tci.SiteInternet, second, seed) < percentage
		if firstHeldOut != secondHeldOut {
			return seed
		}
	}
	t.Fatal("could not find deterministic split seed")
	return ""
}

func fixedTrainingTime() time.Time {
	return time.Date(2026, 7, 20, 12, 0, 0, 0, time.UTC)
}
