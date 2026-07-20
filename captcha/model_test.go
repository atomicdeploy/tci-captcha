package captcha

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"image"
	"image/color"
	"math"
	"strings"
	"testing"

	tci "github.com/atomicdeploy/tci-captcha"
)

func TestModelJSONStrictVersionAndValidation(t *testing.T) {
	model, _, _ := syntheticModelAndChallenge(t)
	encoded, err := json.Marshal(model)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadModelJSON(encoded)
	if err != nil || loaded.ID != model.ID {
		t.Fatalf("LoadModelJSON() = %+v, %v", loaded, err)
	}
	unknown := strings.TrimSuffix(string(encoded), "}") + `,"unknown":true}`
	if _, err := LoadModelJSON([]byte(unknown)); !errors.Is(err, ErrInvalidModel) {
		t.Fatalf("unknown-field error = %v", err)
	}
	wrongVersion := *model
	wrongVersion.FormatVersion++
	encoded, _ = json.Marshal(wrongVersion)
	if _, err := LoadModelJSON(encoded); !errors.Is(err, ErrInvalidModel) {
		t.Fatalf("version error = %v", err)
	}
	if _, err := LoadModelJSON(append(encoded, []byte(` {}`)...)); !errors.Is(err, ErrInvalidModel) {
		t.Fatalf("trailing-value error = %v", err)
	}
}

func TestModelJSONReaderIsBoundedAndStrict(t *testing.T) {
	model, _, _ := syntheticModelAndChallenge(t)
	encoded, err := json.Marshal(model)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadModelJSONReader(bytes.NewReader(encoded))
	if err != nil || loaded.Profile != model.Profile {
		t.Fatalf("LoadModelJSONReader() = %+v, %v", loaded, err)
	}
	if _, err := LoadModelJSONReader(bytes.NewReader(append(encoded, []byte(` {}`)...))); !errors.Is(err, ErrInvalidModel) {
		t.Fatalf("reader trailing-value error = %v", err)
	}
	if _, err := LoadModelJSONReader(nil); !errors.Is(err, ErrInvalidModel) {
		t.Fatalf("nil-reader error = %v", err)
	}
	oversized := &countingModelReader{}
	if _, err := LoadModelJSONReader(oversized); !errors.Is(err, ErrInvalidModel) || oversized.read != maxModelBytes+1 {
		t.Fatalf("oversized reader error/read = %v / %d", err, oversized.read)
	}
}

func TestModelRequiresExactBoundProfile(t *testing.T) {
	model, _, _ := syntheticModelAndChallenge(t)
	mutations := []func(*Profile){
		func(profile *Profile) { profile.Name = "other" },
		func(profile *Profile) { profile.Width++; profile.MaxPixels += int64(profile.Height) },
		func(profile *Profile) { profile.Height++; profile.MaxPixels += int64(profile.Width) },
		func(profile *Profile) { profile.MinLength-- },
		func(profile *Profile) { profile.MaxLength++ },
		func(profile *Profile) { profile.Charset = "10" },
		func(profile *Profile) { profile.CasePolicy = CasePolicyASCIILower },
		func(profile *Profile) { profile.MinScore += 0.01 },
		func(profile *Profile) { profile.MaxImageBytes++ },
		func(profile *Profile) { profile.MaxPixels++ },
	}
	for index, mutate := range mutations {
		profile := model.Profile
		mutate(&profile)
		if err := profile.Validate(); err != nil {
			t.Fatalf("mutation %d produced invalid test profile: %v", index, err)
		}
		if err := validateModelForProfile(model, profile); !errors.Is(err, ErrInvalidModel) {
			t.Errorf("mutation %d compatibility error = %v", index, err)
		}
	}
}

func TestModelSolverDeterministicEndToEnd(t *testing.T) {
	model, challenge, expected := syntheticModelAndChallenge(t)
	solver, err := NewModelSolver(model)
	if err != nil {
		t.Fatal(err)
	}
	first, err := solver.Solve(context.Background(), challenge)
	if err != nil {
		t.Fatalf("Solve() error = %v; result = %+v", err, first)
	}
	if first.Text != expected || first.Score < .99 || first.Method != "model/synthetic-v1" {
		t.Fatalf("Solve() = %+v", first)
	}
	for iteration := 0; iteration < 10; iteration++ {
		next, err := solver.Solve(context.Background(), challenge)
		if err != nil || next != first {
			t.Fatalf("iteration %d = %+v, %v; want %+v", iteration, next, err, first)
		}
	}
}

func TestModelSolverAbstainsWithoutValidatedModel(t *testing.T) {
	_, challenge, _ := syntheticModelAndChallenge(t)
	result, err := NewDefaultSolver().Solve(context.Background(), challenge)
	if result.Text != "" || result.Score != 0 || result.Method != "model" ||
		!errors.Is(err, tci.ErrLowConfidence) || !errors.Is(err, ErrSolverUnavailable) {
		t.Fatalf("default Solve() = %+v, %v", result, err)
	}
}

func TestModelSolverRejectsNilContextAndInvalidModel(t *testing.T) {
	model, challenge, _ := syntheticModelAndChallenge(t)
	solver, err := NewModelSolver(model)
	if err != nil {
		t.Fatal(err)
	}
	//lint:ignore SA1012 deliberate nil-context API regression
	if _, err := solver.Solve(nil, challenge); !errors.Is(err, ErrInvalidContext) {
		t.Fatalf("nil-context error = %v", err)
	}
	model.MinMargin = math.NaN()
	if _, err := NewModelSolver(model); !errors.Is(err, ErrInvalidModel) {
		t.Fatalf("invalid-model constructor error = %v", err)
	}
	if _, err := NewModelSolver(nil); !errors.Is(err, ErrInvalidModel) {
		t.Fatalf("nil-model constructor error = %v", err)
	}
}

func TestModelSolverPreflightsBeforeImageDecode(t *testing.T) {
	model, challenge, _ := syntheticModelAndChallenge(t)
	challenge.Image = []byte("not an image")
	result, err := NewDefaultSolver().Solve(context.Background(), challenge)
	if result.Method != "model" || !errors.Is(err, tci.ErrLowConfidence) || !errors.Is(err, ErrSolverUnavailable) {
		t.Fatalf("nil-model Solve() = %+v, %v", result, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	solver, err := NewModelSolver(model)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := solver.Solve(ctx, challenge); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled-context error = %v", err)
	}
}

func TestModelSolverRejectsAmbiguousLabels(t *testing.T) {
	model, challenge, _ := syntheticModelAndChallenge(t)
	model.Templates[1].Features = append([]float64(nil), model.Templates[0].Features...)
	solver, err := NewModelSolver(model)
	if err != nil {
		t.Fatal(err)
	}
	result, err := solver.Solve(context.Background(), challenge)
	if result.Text == "" || !errors.Is(err, tci.ErrLowConfidence) {
		t.Fatalf("ambiguous Solve() = %+v, %v", result, err)
	}
}

func TestModelSolverClassifiesWithRawFallback(t *testing.T) {
	model, challenge, expected := syntheticModelAndChallenge(t)
	model.Preprocess.MinComponentPixels = 10_000 // deliberately removes every clean component
	solver, err := NewModelSolver(model)
	if err != nil {
		t.Fatal(err)
	}
	result, err := solver.Solve(context.Background(), challenge)
	if err != nil || result.Text != expected {
		t.Fatalf("raw-fallback Solve() = %+v, %v", result, err)
	}
}

func TestModelSolverOwnsCallerModelDuringConcurrentMutation(t *testing.T) {
	model, challenge, expected := syntheticModelAndChallenge(t)
	solver, err := NewModelSolver(model)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for iteration := 0; iteration < 1_000; iteration++ {
			model.ID = "mutated"
			model.Profile.MinScore = 1
			model.Templates[0].Features[0] = float64(iteration % 2)
		}
	}()
	for iteration := 0; iteration < 20; iteration++ {
		result, err := solver.Solve(context.Background(), challenge)
		if err != nil || result.Text != expected || result.Method != "model/synthetic-v1" {
			t.Fatalf("private solver changed at iteration %d: %+v, %v", iteration, result, err)
		}
	}
	<-done
}

func TestSegmentationCandidatesAreBoundedAndDeterministic(t *testing.T) {
	_, challenge, _ := syntheticModelAndChallenge(t)
	decoded, _, err := DecodeImage(challenge)
	if err != nil {
		t.Fatal(err)
	}
	processed, err := PreprocessImage(decoded, DefaultPreprocessConfig())
	if err != nil {
		t.Fatal(err)
	}
	first, err := SegmentCandidates(processed, 2)
	if err != nil {
		t.Fatal(err)
	}
	second, err := SegmentCandidates(processed, 2)
	if err != nil || segmentKey(first[0]) != segmentKey(second[0]) {
		t.Fatalf("segmentation was not deterministic: %v", err)
	}
	for _, candidate := range first {
		if len(candidate) != 2 {
			t.Fatalf("candidate length = %d", len(candidate))
		}
		for _, region := range candidate {
			if region.Empty() || !region.In(image.Rect(0, 0, challenge.Profile.Width, challenge.Profile.Height)) {
				t.Fatalf("invalid segment: %v", region)
			}
		}
	}
}

func syntheticModelAndChallenge(t *testing.T) (*Model, Challenge, string) {
	t.Helper()
	const width, height = 16, 10
	canvas := image.NewNRGBA(image.Rect(0, 0, width, height))
	fill(canvas, color.NRGBA{R: 255, G: 255, B: 255, A: 255})
	ink := color.NRGBA{R: 15, G: 30, B: 90, A: 255}
	// A box-shaped zero at x=1..5.
	for x := 1; x <= 5; x++ {
		canvas.SetNRGBA(x, 2, ink)
		canvas.SetNRGBA(x, 7, ink)
	}
	for y := 2; y <= 7; y++ {
		canvas.SetNRGBA(1, y, ink)
		canvas.SetNRGBA(5, y, ink)
	}
	// A stem-and-base one at x=10..13.
	for y := 2; y <= 7; y++ {
		canvas.SetNRGBA(12, y, ink)
	}
	for x := 10; x <= 13; x++ {
		canvas.SetNRGBA(x, 7, ink)
	}
	canvas.SetNRGBA(11, 3, ink)

	config := DefaultPreprocessConfig()
	processed, err := PreprocessImage(canvas, config)
	if err != nil {
		t.Fatal(err)
	}
	zero, err := GlyphFeatures(processed.Clean, image.Rect(1, 1, 8, 9), 10, 10)
	if err != nil {
		t.Fatal(err)
	}
	one, err := GlyphFeatures(processed.Clean, image.Rect(8, 1, 14, 9), 10, 10)
	if err != nil {
		t.Fatal(err)
	}
	profile := testProfile(width, height, 2, 2, "01")
	profile.MinScore = .8
	model := &Model{
		FormatVersion: ModelFormatVersion,
		ID:            "synthetic-v1",
		Profile:       profile,
		FeatureWidth:  10,
		FeatureHeight: 10,
		Preprocess:    config,
		MinMargin:     .05,
		Templates: []GlyphTemplate{
			{Label: "0", Features: zero},
			{Label: "1", Features: one},
		},
	}
	return model, Challenge{Image: encodePNG(t, canvas), ContentType: "image/png", Profile: profile}, "01"
}

type countingModelReader struct{ read int }

func (reader *countingModelReader) Read(buffer []byte) (int, error) {
	for index := range buffer {
		buffer[index] = 'x'
	}
	reader.read += len(buffer)
	return len(buffer), nil
}
