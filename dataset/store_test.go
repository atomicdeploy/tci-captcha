package dataset

import (
	"bytes"
	"encoding/json"
	"image"
	"image/color"
	"image/gif"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	tci "github.com/atomicdeploy/tci-captcha"
	"github.com/atomicdeploy/tci-captcha/captcha"
)

func pngFixture(t *testing.T, site tci.Site) []byte {
	t.Helper()
	profile := captcha.LegacyProfile()
	if site == tci.SiteFTTH {
		profile = captcha.FTTHProfile()
	}
	img := image.NewGray(image.Rect(0, 0, profile.Width, profile.Height))
	img.SetGray(4, 4, color.Gray{Y: 10})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestStoreRoundTripAndCorrection(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	captured := time.Date(2026, 7, 20, 10, 0, 0, 0, time.UTC)
	img, err := store.AddImage(tci.SiteInternet, bytes.NewReader(pngFixture(t, tci.SiteInternet)), captured)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(store.Root(), filepath.FromSlash(img.File))); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Label(img, "۱۲۳۴۵", "human", captured.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Label(img, "54321", "human-correction", captured.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	records, err := store.Records()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].LabelASCII != "54321" {
		t.Fatalf("unexpected records: %#v", records)
	}
}

func TestStoreRejectsInvalidLabelAndImage(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddImage(tci.SiteInternet, bytes.NewReader([]byte("not an image")), time.Time{}); err == nil {
		t.Fatal("expected invalid image error")
	}
	legacy := captcha.LegacyProfile()
	animatedFormat := image.NewPaletted(image.Rect(0, 0, legacy.Width, legacy.Height), color.Palette{color.White, color.Black})
	var gifBytes bytes.Buffer
	if err := gif.Encode(&gifBytes, animatedFormat, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddImage(tci.SiteInternet, bytes.NewReader(gifBytes.Bytes()), time.Time{}); err == nil {
		t.Fatal("GIF should be rejected by the JPEG/PNG dataset contract")
	}
	img, err := store.AddImage(tci.SiteFTTH, bytes.NewReader(pngFixture(t, tci.SiteFTTH)), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Label(img, "../../secret", "human", time.Time{}); err == nil {
		t.Fatal("expected invalid label error")
	}
	if _, err := store.Label(img, "ABC1", "human", time.Time{}); err != nil {
		t.Fatalf("safe raw FTTH label with custom-profile length was rejected: %v", err)
	}
	for _, invalid := range []string{"ABC-1", "ABC 1", "ABC\n1", strings.Repeat("A", maxRawLabelRunes+1)} {
		if _, err := store.Label(img, invalid, "human", time.Time{}); err == nil {
			t.Fatalf("unsafe raw FTTH label %q was accepted", invalid)
		}
	}
}

func TestStoreRawLabelEnvelopeAndReadCanonicalization(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	captured := time.Date(2026, 7, 20, 10, 0, 0, 0, time.UTC)
	legacyImage, err := store.AddImage(tci.SiteInternet, bytes.NewReader(pngFixture(t, tci.SiteInternet)), captured)
	if err != nil {
		t.Fatal(err)
	}
	legacyRecord, err := store.Label(legacyImage, "١۲۳", "human", captured.Add(time.Minute))
	if err != nil {
		t.Fatalf("short raw legacy label was rejected: %v", err)
	}
	if legacyRecord.LabelASCII != "123" {
		t.Fatalf("stored legacy label = %q, want canonical ASCII", legacyRecord.LabelASCII)
	}

	// Records also canonicalizes a valid historical/manual schema-v1 line that
	// contains Persian/Arabic-Indic digits instead of assuming every producer
	// passed through Store.Label.
	legacyRecord.LabelASCII = "۹٨٧"
	line, err := json.Marshal(legacyRecord)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store.Root(), "labels.jsonl"), append(line, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	records, err := store.Records()
	if err != nil {
		t.Fatalf("read raw legacy label: %v", err)
	}
	if len(records) != 1 || records[0].LabelASCII != "987" {
		t.Fatalf("canonical records = %#v, want one label 987", records)
	}

	ftthImage, err := store.AddImage(tci.SiteFTTH, bytes.NewReader(pngFixture(t, tci.SiteFTTH)), captured)
	if err != nil {
		t.Fatal(err)
	}
	longFTTH := strings.Repeat("A", maxRawLabelRunes)
	if _, err := store.Label(ftthImage, longFTTH, "human", captured.Add(2*time.Minute)); err != nil {
		t.Fatalf("maximum-length raw FTTH label was rejected: %v", err)
	}
	if _, err := store.Label(ftthImage, strings.Repeat("A", maxRawLabelRunes+1), "human", captured.Add(3*time.Minute)); err == nil {
		t.Fatal("oversized raw FTTH label was accepted")
	}
	if _, err := store.Label(legacyImage, strings.Repeat("1", maxRawLabelRunes), "human", captured.Add(4*time.Minute)); err != nil {
		t.Fatalf("maximum-length raw legacy label was rejected: %v", err)
	}
	for _, invalid := range []string{"", "12 3", "12\t3", "12\x003", "12A3", strings.Repeat("1", maxRawLabelRunes+1)} {
		if _, err := store.Label(legacyImage, invalid, "human", captured.Add(5*time.Minute)); err == nil {
			t.Fatalf("unsafe raw legacy label %q was accepted", invalid)
		}
	}
}

func TestStoreRejectsHeaderOnlyWrongProfileAndForgedReferences(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	valid := pngFixture(t, tci.SiteInternet)
	truncated := valid[:len(valid)-8]
	if _, err := store.AddImage(tci.SiteInternet, bytes.NewReader(truncated), time.Time{}); err == nil {
		t.Fatal("header-only truncated PNG was accepted")
	}
	wrongSize := image.NewGray(image.Rect(0, 0, 16, 8))
	var encoded bytes.Buffer
	if err := png.Encode(&encoded, wrongSize); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddImage(tci.SiteInternet, bytes.NewReader(encoded.Bytes()), time.Time{}); err == nil {
		t.Fatal("wrong-profile dimensions were accepted")
	}
	forged := Image{
		SHA256: strings.Repeat("0", 64), File: "../../outside.png", Site: tci.SiteInternet,
	}
	if _, err := store.Label(forged, "12345", "human", time.Time{}); err == nil {
		t.Fatal("forged image reference was accepted")
	}
}

func TestStoreBoundsMetadataAndDetectsTampering(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	img, err := store.AddImage(tci.SiteInternet, bytes.NewReader(pngFixture(t, tci.SiteInternet)), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Label(img, "12345", strings.Repeat("x", maxSourceBytes+1), time.Time{}); err == nil {
		t.Fatal("oversized source was accepted")
	}
	path := filepath.Join(store.Root(), filepath.FromSlash(img.File))
	if err := os.WriteFile(path, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Label(img, "12345", "human", time.Time{}); err == nil {
		t.Fatal("tampered image was accepted")
	}
}

func TestStoreConcurrentDuplicateAdd(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	data := pngFixture(t, tci.SiteInternet)
	const workers = 8
	results := make(chan Image, workers)
	errorsSeen := make(chan error, workers)
	var group sync.WaitGroup
	for index := 0; index < workers; index++ {
		group.Add(1)
		go func() {
			defer group.Done()
			img, err := store.AddImage(tci.SiteInternet, bytes.NewReader(data), time.Time{})
			results <- img
			errorsSeen <- err
		}()
	}
	group.Wait()
	close(results)
	close(errorsSeen)
	for err := range errorsSeen {
		if err != nil {
			t.Fatal(err)
		}
	}
	var first Image
	for img := range results {
		if first.SHA256 == "" {
			first = img
		} else if img.SHA256 != first.SHA256 || img.File != first.File {
			t.Fatalf("duplicate add returned inconsistent images: %+v vs %+v", first, img)
		}
	}
	if _, err := store.Label(first, "12345", "human", time.Time{}); err != nil {
		t.Fatalf("concurrently stored image is unusable: %v", err)
	}
}

func TestStoreInstancesForCanonicalRootShareConcurrencyLock(t *testing.T) {
	root := t.TempDir()
	first, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	second, err := New(filepath.Join(root, "."))
	if err != nil {
		t.Fatal(err)
	}
	if first.mu != second.mu {
		t.Fatal("stores for the same canonical root did not share a mutex")
	}

	const workers = 16
	var group sync.WaitGroup
	errorsSeen := make(chan error, workers)
	for index := 0; index < workers; index++ {
		index := index
		group.Add(1)
		go func() {
			defer group.Done()
			profile := captcha.LegacyProfile()
			fixture := image.NewGray(image.Rect(0, 0, profile.Width, profile.Height))
			fixture.SetGray(index+1, index+1, color.Gray{Y: uint8(index + 1)})
			var encoded bytes.Buffer
			if err := png.Encode(&encoded, fixture); err != nil {
				errorsSeen <- err
				return
			}
			store := first
			if index%2 != 0 {
				store = second
			}
			stored, err := store.AddImage(tci.SiteInternet, bytes.NewReader(encoded.Bytes()), time.Time{})
			if err == nil {
				_, err = store.Label(stored, "12345", "concurrency-test", time.Time{})
			}
			errorsSeen <- err
		}()
	}
	group.Wait()
	close(errorsSeen)
	for err := range errorsSeen {
		if err != nil {
			t.Fatal(err)
		}
	}
	records, err := first.Records()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != workers {
		t.Fatalf("concurrent labels = %d, want %d", len(records), workers)
	}
}

func TestStoreRefusesSymlinkedLabelFile(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	img, err := store.AddImage(tci.SiteInternet, bytes.NewReader(pngFixture(t, tci.SiteInternet)), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(target, []byte("unchanged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(store.Root(), "labels.jsonl")); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if _, err := store.Label(img, "12345", "human", time.Time{}); err == nil {
		t.Fatal("symlinked label file was accepted")
	}
	content, err := os.ReadFile(target)
	if err != nil || string(content) != "unchanged" {
		t.Fatalf("symlink target changed: %q, %v", content, err)
	}
}
