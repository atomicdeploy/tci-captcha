package main

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/png"
	"strings"
	"testing"

	tci "github.com/atomicdeploy/tci-captcha"
	"github.com/atomicdeploy/tci-captcha/captcha"
	"github.com/atomicdeploy/tci-captcha/dataset"
)

func TestManualCapturePreservesRawCaseAndSubmitsCanonicalAnswer(t *testing.T) {
	t.Parallel()
	store, err := dataset.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	capture := newManualDatasetCapture(store)
	ui := &promptTestUI{line: " \tAbC123\u00a0"}
	var output bytes.Buffer
	solver := newManualCaptchaSolver(ui, &output, func(string) error { return nil }, capture)

	result, err := solver.Solve(context.Background(), captcha.Challenge{
		Site:        tci.SiteFTTH,
		Image:       promptTestPNG(t, captcha.FTTHProfile()),
		ContentType: "image/png",
		Profile:     captcha.FTTHProfile(),
	})
	if err != nil {
		t.Fatalf("Solve: %v", err)
	}
	if result.Text != "abc123" {
		t.Fatalf("submitted answer = %q, want canonical lowercase", result.Text)
	}

	capture.mu.Lock()
	staged := ""
	if capture.pending != nil {
		staged = string(capture.pending.label)
	}
	capture.mu.Unlock()
	if staged != "AbC123" {
		t.Fatalf("staged label = %q, want human-observed case", staged)
	}
	if strings.Contains(output.String(), staged) || strings.Contains(output.String(), result.Text) {
		t.Fatal("CAPTCHA answer leaked to command output")
	}

	records, err := store.Records()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 0 {
		t.Fatalf("label persisted before authenticated commit: %+v", records)
	}
	if err := capture.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	records, err = store.Records()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].LabelASCII != "AbC123" {
		t.Fatalf("persisted labels = %+v, want raw-case FTTH label", records)
	}
}

func TestManualCaptureRejectsEmbeddedWhitespaceAndControlsWithoutLeak(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{"Ab C12", "Ab\n123", "Ab\x00123"} {
		raw := raw
		t.Run(strings.ReplaceAll(raw, "\x00", "NUL"), func(t *testing.T) {
			t.Parallel()
			capture := newManualDatasetCapture(nil)
			ui := &promptTestUI{line: raw}
			var output bytes.Buffer
			solver := newManualCaptchaSolver(ui, &output, func(string) error { return nil }, capture)
			_, err := solver.Solve(context.Background(), captcha.Challenge{
				Site:        tci.SiteFTTH,
				Image:       promptTestPNG(t, captcha.FTTHProfile()),
				ContentType: "image/png",
				Profile:     captcha.FTTHProfile(),
			})
			if !errors.Is(err, captcha.ErrInvalidAnswer) {
				t.Fatalf("Solve error = %v, want ErrInvalidAnswer", err)
			}
			capture.mu.Lock()
			pending := capture.pending
			capture.mu.Unlock()
			if pending != nil {
				t.Fatal("invalid raw label was staged")
			}
			if strings.Contains(output.String(), raw) || strings.Contains(err.Error(), raw) {
				t.Fatal("invalid CAPTCHA answer leaked to output or error")
			}
		})
	}
}

type promptTestUI struct {
	line string
}

func (*promptTestUI) Interactive() bool { return true }

func (ui *promptTestUI) ReadLine(string) (string, error) { return ui.line, nil }

func (*promptTestUI) ReadSecret(string) ([]byte, error) {
	return nil, errors.New("unexpected secret prompt")
}

func promptTestPNG(t *testing.T, profile captcha.Profile) []byte {
	t.Helper()
	var encoded bytes.Buffer
	if err := png.Encode(&encoded, image.NewGray(image.Rect(0, 0, profile.Width, profile.Height))); err != nil {
		t.Fatal(err)
	}
	return encoded.Bytes()
}
