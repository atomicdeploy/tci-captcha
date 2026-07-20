package captcha

import (
	"bytes"
	"errors"
	"image"
	"image/color"
	"image/png"
	"testing"
)

func TestDecodeImageEnforcesLimitsAndMetadata(t *testing.T) {
	encoded := encodePNG(t, image.NewNRGBA(image.Rect(0, 0, 2, 2)))
	challenge := Challenge{Image: encoded, ContentType: "image/png; charset=binary", Profile: testProfile(2, 2, 1, 1, "0")}
	decoded, format, err := DecodeImage(challenge)
	if err != nil || format != "png" || decoded.Bounds().Dx() != 2 {
		t.Fatalf("DecodeImage() = %v, %q, %v", decoded, format, err)
	}

	wrongType := challenge
	wrongType.ContentType = "image/jpeg"
	if _, _, err := DecodeImage(wrongType); !errors.Is(err, ErrInvalidImage) {
		t.Fatalf("content mismatch error = %v", err)
	}

	wrongSize := challenge
	wrongSize.Image = encodePNG(t, image.NewNRGBA(image.Rect(0, 0, 3, 2)))
	if _, _, err := DecodeImage(wrongSize); !errors.Is(err, ErrInvalidImage) {
		t.Fatalf("dimension/pixel error = %v", err)
	}

	tooManyBytes := challenge
	tooManyBytes.Profile.MaxImageBytes = int64(len(encoded) - 1)
	if _, _, err := DecodeImage(tooManyBytes); !errors.Is(err, ErrInvalidImage) {
		t.Fatalf("byte-limit error = %v", err)
	}

	malformed := challenge
	malformed.Image = []byte("not an image")
	if _, _, err := DecodeImage(malformed); !errors.Is(err, ErrInvalidImage) {
		t.Fatalf("malformed error = %v", err)
	}
}

func TestPreprocessBackgroundDistanceAndNoiseRemoval(t *testing.T) {
	canvas := image.NewNRGBA(image.Rect(0, 0, 8, 6))
	fill(canvas, color.NRGBA{R: 250, G: 250, B: 250, A: 255})
	for y := 2; y <= 4; y++ {
		for x := 2; x <= 3; x++ {
			canvas.SetNRGBA(x, y, color.NRGBA{R: 20, G: 30, B: 80, A: 255})
		}
	}
	canvas.SetNRGBA(6, 2, color.NRGBA{A: 255}) // isolated dot
	processed, err := PreprocessImage(canvas, PreprocessConfig{
		BackgroundDistance: 30,
		MinComponentPixels: 2,
		MaxLineThickness:   0,
		MinLineAspectRatio: 8,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !processed.Raw.At(6, 2) || processed.Clean.At(6, 2) {
		t.Fatal("isolated dot was not retained in Raw and removed from Clean")
	}
	if !processed.Clean.At(2, 3) {
		t.Fatal("glyph component was removed")
	}
	if processed.Background.R != 250 || processed.Background.G != 250 || processed.Background.B != 250 {
		t.Fatalf("background = %+v", processed.Background)
	}
}

func TestPreprocessRemovesLongThinDiagonalButKeepsGlyph(t *testing.T) {
	canvas := image.NewNRGBA(image.Rect(0, 0, 24, 24))
	fill(canvas, color.NRGBA{R: 255, G: 255, B: 255, A: 255})
	ink := color.NRGBA{A: 255}
	for offset := 2; offset < 22; offset++ {
		canvas.SetNRGBA(offset, offset, ink)
	}
	for y := 3; y < 10; y++ {
		for x := 17; x < 21; x++ {
			canvas.SetNRGBA(x, y, ink)
		}
	}
	processed, err := PreprocessImage(canvas, DefaultPreprocessConfig())
	if err != nil {
		t.Fatal(err)
	}
	if !processed.Raw.At(12, 12) || processed.Clean.At(12, 12) {
		t.Fatal("long isolated diagonal was not removed")
	}
	if !processed.Clean.At(18, 5) {
		t.Fatal("character-sized glyph was removed")
	}
}

func TestSegmentationPlansRecoverFromEmptyCleanMask(t *testing.T) {
	raw, err := NewMask(12, 6)
	if err != nil {
		t.Fatal(err)
	}
	clean, err := NewMask(12, 6)
	if err != nil {
		t.Fatal(err)
	}
	for y := 1; y < 5; y++ {
		raw.Set(1, y, true)
		raw.Set(2, y, true)
		raw.Set(9, y, true)
		raw.Set(10, y, true)
	}
	plans, err := SegmentationPlans(PreprocessResult{Raw: raw, Clean: clean}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(plans) == 0 {
		t.Fatal("no raw fallback plans")
	}
	for _, plan := range plans {
		if plan.Source != SegmentationRaw || !plan.Mask.At(1, 2) {
			t.Fatalf("fallback plan lost raw evidence: %+v", plan)
		}
	}
}

func encodePNG(t *testing.T, source image.Image) []byte {
	t.Helper()
	var output bytes.Buffer
	if err := png.Encode(&output, source); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}

func fill(target *image.NRGBA, value color.NRGBA) {
	for y := target.Bounds().Min.Y; y < target.Bounds().Max.Y; y++ {
		for x := target.Bounds().Min.X; x < target.Bounds().Max.X; x++ {
			target.SetNRGBA(x, y, value)
		}
	}
}
