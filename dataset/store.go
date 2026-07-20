// Package dataset stores CAPTCHA images and human-verified labels without
// retaining portal sessions or account data.
package dataset

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/atomicdeploy/tci-captcha"
	"github.com/atomicdeploy/tci-captcha/captcha"
)

const (
	SchemaVersion      = 1
	maxImageBytes      = 2 << 20
	maxRecordLineBytes = 64 << 10
	maxSourceBytes     = 128
	maxImageFileBytes  = 256
	maxRawLabelRunes   = 128
)

// Record is one immutable, full-image ground-truth label. CAPTCHA answers are
// normalized to ASCII before storage.
type Record struct {
	Schema      int       `json:"schema"`
	ImageSHA256 string    `json:"image_sha256"`
	ImageFile   string    `json:"image_file"`
	Site        tci.Site  `json:"site"`
	LabelASCII  string    `json:"label_ascii"`
	Source      string    `json:"source"`
	CapturedAt  time.Time `json:"captured_at"`
	LabeledAt   time.Time `json:"labeled_at"`
}

// Image identifies an original image saved in the store.
type Image struct {
	SHA256     string
	File       string
	Site       tci.Site
	CapturedAt time.Time
}

// Store is safe for concurrent use within one process, including through
// independently constructed Store values that resolve to the same canonical
// root. It does not provide a cross-process file lock: callers must ensure that
// only one process writes a dataset root at a time. A label is append-only;
// corrections create a new record and readers select the latest record.
type Store struct {
	root string
	mu   *sync.Mutex
}

var sharedStoreMutexes = struct {
	sync.Mutex
	byRoot map[string]*sync.Mutex
}{byRoot: make(map[string]*sync.Mutex)}

func New(root string) (*Store, error) {
	if strings.TrimSpace(root) == "" {
		return nil, errors.New("dataset root is empty")
	}
	canonical, err := canonicalDatasetRoot(root)
	if err != nil {
		return nil, err
	}
	return &Store{root: canonical, mu: sharedStoreMutex(canonical)}, nil
}

func canonicalDatasetRoot(root string) (string, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("resolve dataset root: %w", err)
	}
	abs = filepath.Clean(abs)

	// EvalSymlinks requires the complete path to exist. Resolve the nearest
	// existing ancestor and restore a missing suffix without creating it.
	current := abs
	var missing []string
	for {
		resolved, resolveErr := filepath.EvalSymlinks(current)
		if resolveErr == nil {
			for index := len(missing) - 1; index >= 0; index-- {
				resolved = filepath.Join(resolved, missing[index])
			}
			return filepath.Clean(resolved), nil
		}
		if !errors.Is(resolveErr, os.ErrNotExist) {
			return "", fmt.Errorf("resolve dataset root symlinks: %w", resolveErr)
		}
		parent := filepath.Dir(current)
		if parent == current {
			return abs, nil
		}
		missing = append(missing, filepath.Base(current))
		current = parent
	}
}

func sharedStoreMutex(root string) *sync.Mutex {
	key := filepath.Clean(root)
	if runtime.GOOS == "windows" {
		key = strings.ToLower(key)
	}
	sharedStoreMutexes.Lock()
	defer sharedStoreMutexes.Unlock()
	if mutex := sharedStoreMutexes.byRoot[key]; mutex != nil {
		return mutex
	}
	mutex := new(sync.Mutex)
	sharedStoreMutexes.byRoot[key] = mutex
	return mutex
}

func (s *Store) Root() string { return s.root }

// AddImage validates and stores exact JPEG or PNG bytes under their digest.
// GIF is intentionally rejected because the labeling UI and portable dataset
// contract do not support animated or multi-frame inputs.
func (s *Store) AddImage(site tci.Site, r io.Reader, capturedAt time.Time) (Image, error) {
	profile, err := profileForSite(site)
	if err != nil {
		return Image{}, err
	}
	if r == nil {
		return Image{}, errors.New("image reader is nil")
	}
	data, err := io.ReadAll(io.LimitReader(r, maxImageBytes+1))
	if err != nil {
		return Image{}, fmt.Errorf("read image: %w", err)
	}
	if len(data) == 0 || len(data) > maxImageBytes {
		return Image{}, fmt.Errorf("image size %d is outside allowed range", len(data))
	}
	cfg, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return Image{}, fmt.Errorf("decode image header: %w", err)
	}
	if cfg.Width != profile.Width || cfg.Height != profile.Height {
		return Image{}, fmt.Errorf("image dimensions %dx%d do not match %s profile", cfg.Width, cfg.Height, site)
	}
	ext := map[string]string{"jpeg": ".jpg", "png": ".png"}[format]
	if ext == "" {
		return Image{}, fmt.Errorf("unsupported image format %q", format)
	}
	if _, _, err := captcha.DecodeImage(captcha.Challenge{Site: site, Image: data, Profile: profile}); err != nil {
		return Image{}, fmt.Errorf("decode complete image: %w", err)
	}
	digest := sha256.Sum256(data)
	sha := hex.EncodeToString(digest[:])
	if capturedAt.IsZero() {
		capturedAt = time.Now().UTC()
	} else {
		capturedAt = capturedAt.UTC()
	}
	rel := filepath.Join("images", string(site), sha+ext)
	abs := filepath.Join(s.root, rel)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		return Image{}, fmt.Errorf("create image directory: %w", err)
	}
	f, err := os.OpenFile(abs, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if !errors.Is(err, os.ErrExist) {
			return Image{}, fmt.Errorf("create image: %w", err)
		}
		if _, err := s.validateStoredImage(Image{SHA256: sha, File: filepath.ToSlash(rel), Site: site, CapturedAt: capturedAt}); err != nil {
			return Image{}, fmt.Errorf("existing image failed validation: %w", err)
		}
	} else {
		if _, writeErr := f.Write(data); writeErr != nil {
			_ = f.Close()
			_ = os.Remove(abs)
			return Image{}, fmt.Errorf("write image: %w", writeErr)
		}
		if syncErr := f.Sync(); syncErr != nil {
			_ = f.Close()
			_ = os.Remove(abs)
			return Image{}, fmt.Errorf("sync image: %w", syncErr)
		}
		if closeErr := f.Close(); closeErr != nil {
			_ = os.Remove(abs)
			return Image{}, fmt.Errorf("close image: %w", closeErr)
		}
	}
	return Image{SHA256: sha, File: filepath.ToSlash(rel), Site: site, CapturedAt: capturedAt}, nil
}

// Label appends a human-verified label for an image already in the store.
func (s *Store) Label(img Image, label, source string, labeledAt time.Time) (Record, error) {
	label = normalizeDigits(label)
	if err := validateLabel(img.Site, label); err != nil {
		return Record{}, err
	}
	if source == "" {
		source = "human"
	}
	if err := validateSource(source); err != nil {
		return Record{}, err
	}
	if labeledAt.IsZero() {
		labeledAt = time.Now().UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	validated, err := s.validateStoredImage(img)
	if err != nil {
		return Record{}, err
	}
	rec := Record{
		Schema:      SchemaVersion,
		ImageSHA256: validated.SHA256,
		ImageFile:   validated.File,
		Site:        validated.Site,
		LabelASCII:  label,
		Source:      source,
		CapturedAt:  validated.CapturedAt.UTC(),
		LabeledAt:   labeledAt.UTC(),
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return Record{}, fmt.Errorf("encode label: %w", err)
	}
	if len(line)+1 > maxRecordLineBytes {
		return Record{}, errors.New("dataset record exceeds line limit")
	}
	if err := os.MkdirAll(s.root, 0o700); err != nil {
		return Record{}, fmt.Errorf("create dataset root: %w", err)
	}
	labelsPath := filepath.Join(s.root, "labels.jsonl")
	if err := validateRegularOrMissing(labelsPath); err != nil {
		return Record{}, err
	}
	f, err := os.OpenFile(labelsPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return Record{}, fmt.Errorf("open labels: %w", err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return Record{}, fmt.Errorf("set label permissions: %w", err)
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		_ = f.Close()
		return Record{}, fmt.Errorf("append label: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return Record{}, fmt.Errorf("sync label: %w", err)
	}
	if err := f.Close(); err != nil {
		return Record{}, fmt.Errorf("close label: %w", err)
	}
	return rec, nil
}

// Records returns the latest valid label for each site and image, sorted by
// site and then digest.
func (s *Store) Records() ([]Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	labelsPath := filepath.Join(s.root, "labels.jsonl")
	if err := validateRegularOrMissing(labelsPath); err != nil {
		return nil, err
	}
	f, err := os.Open(labelsPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open labels: %w", err)
	}
	defer f.Close()
	latest := make(map[string]Record)
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 16<<10), maxRecordLineBytes)
	for scanner.Scan() {
		var rec Record
		decoder := json.NewDecoder(bytes.NewReader(scanner.Bytes()))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&rec); err != nil {
			return nil, fmt.Errorf("decode labels line: %w", err)
		}
		var trailing any
		if err := decoder.Decode(&trailing); err != io.EOF {
			return nil, errors.New("dataset record has trailing JSON")
		}
		// Schema v1 names this field LabelASCII. Normalize historical/manual
		// Persian and Arabic-Indic legacy digits at the read boundary too, so
		// callers always receive the same canonical ASCII representation that
		// Label writes.
		rec.LabelASCII = normalizeDigits(rec.LabelASCII)
		if rec.Schema != SchemaVersion || validateRecordShape(rec) != nil {
			return nil, errors.New("unsupported or invalid dataset record")
		}
		latest[recordKey(rec.Site, rec.ImageSHA256)] = rec
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan labels: %w", err)
	}
	out := make([]Record, 0, len(latest))
	for _, rec := range latest {
		if _, err := s.validateStoredImage(Image{
			SHA256: rec.ImageSHA256, File: rec.ImageFile, Site: rec.Site, CapturedAt: rec.CapturedAt,
		}); err != nil {
			return nil, fmt.Errorf("validate dataset record image: %w", err)
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Site == out[j].Site {
			return out[i].ImageSHA256 < out[j].ImageSHA256
		}
		return out[i].Site < out[j].Site
	})
	return out, nil
}

func validateLabel(site tci.Site, label string) error {
	if !utf8.ValidString(label) {
		return errors.New("label is not valid UTF-8")
	}
	length := utf8.RuneCountInString(label)
	if length < 1 || length > maxRawLabelRunes {
		return fmt.Errorf("label length must be between 1 and %d characters", maxRawLabelRunes)
	}
	label = normalizeDigits(label)
	switch site {
	case tci.SiteInternet:
		for _, character := range label {
			if character < '0' || character > '9' {
				return fmt.Errorf("label contains a character invalid for %s", site)
			}
		}
	case tci.SiteFTTH:
		for _, character := range label {
			if !((character >= '0' && character <= '9') ||
				(character >= 'A' && character <= 'Z') ||
				(character >= 'a' && character <= 'z')) {
				return fmt.Errorf("label contains a character invalid for %s", site)
			}
		}
	default:
		return fmt.Errorf("unsupported site %q", site)
	}
	return nil
}

func profileForSite(site tci.Site) (captcha.Profile, error) {
	switch site {
	case tci.SiteInternet:
		return captcha.LegacyProfile(), nil
	case tci.SiteFTTH:
		return captcha.FTTHProfile(), nil
	default:
		return captcha.Profile{}, fmt.Errorf("unsupported site %q", site)
	}
}

func validateSource(source string) error {
	if source == "" || len(source) > maxSourceBytes || !utf8.ValidString(source) || strings.TrimSpace(source) != source {
		return errors.New("invalid label source")
	}
	for _, r := range source {
		if unicode.IsControl(r) {
			return errors.New("invalid label source")
		}
	}
	return nil
}

func validateRecordShape(rec Record) error {
	if !validSHA(rec.ImageSHA256) || len(rec.ImageFile) == 0 || len(rec.ImageFile) > maxImageFileBytes ||
		rec.CapturedAt.IsZero() || rec.LabeledAt.IsZero() {
		return errors.New("invalid dataset record")
	}
	if err := validateLabel(rec.Site, rec.LabelASCII); err != nil {
		return err
	}
	if _, _, err := canonicalImagePath(rec.Site, rec.ImageSHA256, rec.ImageFile); err != nil {
		return err
	}
	return validateSource(rec.Source)
}

func recordKey(site tci.Site, sha string) string {
	return string(site) + ":" + sha
}

func (s *Store) validateStoredImage(img Image) (Image, error) {
	validated, _, err := s.readStoredImage(img)
	return validated, err
}

func (s *Store) readStoredImage(img Image) (Image, []byte, error) {
	profile, err := profileForSite(img.Site)
	if err != nil {
		return Image{}, nil, err
	}
	if !validSHA(img.SHA256) {
		return Image{}, nil, errors.New("invalid image digest")
	}
	if len(img.File) == 0 || len(img.File) > maxImageFileBytes {
		return Image{}, nil, errors.New("invalid image path")
	}
	expected, extension, err := canonicalImagePath(img.Site, img.SHA256, img.File)
	if err != nil {
		return Image{}, nil, err
	}
	abs := filepath.Join(s.root, filepath.FromSlash(expected))
	info, err := os.Lstat(abs)
	if err != nil {
		return Image{}, nil, fmt.Errorf("stat stored image: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return Image{}, nil, errors.New("stored image is not a regular file")
	}
	if info.Size() <= 0 || info.Size() > profile.MaxImageBytes {
		return Image{}, nil, errors.New("stored image size is invalid")
	}
	file, err := os.Open(abs)
	if err != nil {
		return Image{}, nil, fmt.Errorf("open stored image: %w", err)
	}
	openedInfo, statErr := file.Stat()
	if statErr != nil {
		_ = file.Close()
		return Image{}, nil, fmt.Errorf("stat opened image: %w", statErr)
	}
	if !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) || openedInfo.Size() != info.Size() {
		_ = file.Close()
		return Image{}, nil, errors.New("stored image changed while opening")
	}
	data, readErr := io.ReadAll(io.LimitReader(file, profile.MaxImageBytes+1))
	closeErr := file.Close()
	if readErr != nil {
		return Image{}, nil, fmt.Errorf("read stored image: %w", readErr)
	}
	if closeErr != nil {
		return Image{}, nil, fmt.Errorf("close stored image: %w", closeErr)
	}
	if len(data) == 0 || int64(len(data)) > profile.MaxImageBytes || int64(len(data)) != info.Size() {
		return Image{}, nil, errors.New("stored image size changed while reading")
	}
	digest := sha256.Sum256(data)
	if hex.EncodeToString(digest[:]) != img.SHA256 {
		return Image{}, nil, errors.New("stored image digest mismatch")
	}
	_, format, err := captcha.DecodeImage(captcha.Challenge{Site: img.Site, Image: data, Profile: profile})
	if err != nil {
		return Image{}, nil, fmt.Errorf("decode stored image: %w", err)
	}
	if (format == "jpeg" && extension != ".jpg") || (format == "png" && extension != ".png") {
		return Image{}, nil, errors.New("stored image extension does not match encoding")
	}
	if img.CapturedAt.IsZero() {
		img.CapturedAt = info.ModTime().UTC()
	} else {
		img.CapturedAt = img.CapturedAt.UTC()
	}
	img.File = expected
	return img, data, nil
}

func canonicalImagePath(site tci.Site, sha, file string) (string, string, error) {
	if _, err := profileForSite(site); err != nil {
		return "", "", err
	}
	if !validSHA(sha) || len(file) == 0 || len(file) > maxImageFileBytes {
		return "", "", errors.New("invalid image path")
	}
	rel := filepath.ToSlash(filepath.Clean(filepath.FromSlash(file)))
	base := filepath.Base(filepath.FromSlash(rel))
	extension := strings.ToLower(filepath.Ext(base))
	if extension != ".jpg" && extension != ".png" {
		return "", "", errors.New("invalid image extension")
	}
	expected := filepath.ToSlash(filepath.Join("images", string(site), sha+extension))
	if rel != expected {
		return "", "", errors.New("image path does not match digest and site")
	}
	return expected, extension, nil
}

func validSHA(value string) bool {
	if len(value) != sha256.Size*2 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func validateRegularOrMissing(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect dataset file: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("dataset file is not a regular file")
	}
	return nil
}

func normalizeDigits(value string) string {
	const ascii = "0123456789"
	persian := []rune("۰۱۲۳۴۵۶۷۸۹")
	arabic := []rune("٠١٢٣٤٥٦٧٨٩")
	var b strings.Builder
	for _, r := range value {
		replaced := false
		for i := range persian {
			if r == persian[i] || r == arabic[i] {
				b.WriteByte(ascii[i])
				replaced = true
				break
			}
		}
		if !replaced {
			b.WriteRune(r)
		}
	}
	return b.String()
}
