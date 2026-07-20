package dataset

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"

	tci "github.com/atomicdeploy/tci-captcha"
	"github.com/atomicdeploy/tci-captcha/captcha"
)

// TrainOptions controls deterministic template extraction from fully labeled
// images. Zero-valued numeric fields receive conservative defaults.
type TrainOptions struct {
	Profile                 captcha.Profile
	ModelID                 string
	FeatureWidth            int
	FeatureHeight           int
	Preprocess              captcha.PreprocessConfig
	MinMargin               float64
	AmbiguityTolerance      float64
	MaxTemplatesPerLabel    int
	MinimumExamplesPerLabel int
	SkipSelfCheck           bool
	selectedImageSHA256     map[string]struct{}
	snapshotRecords         []Record
}

// TrainingReport summarizes the exact material incorporated into a model.
type TrainingReport struct {
	Site              tci.Site       `json:"site"`
	Images            int            `json:"images"`
	Templates         int            `json:"templates"`
	ExamplesPerLabel  map[string]int `json:"examples_per_label"`
	TemplatesPerLabel map[string]int `json:"templates_per_label"`
}

type extractedTemplate struct {
	label       string
	features    []float64
	imageSHA    string
	fingerprint string
}

type trainingImage struct {
	record Record
	data   []byte
}

// TrainModel converts the latest human labels for site into the portable
// captcha.Model schema. It fails closed if any image cannot be deterministically
// segmented, if any profile character lacks coverage, or if the resulting
// model cannot reproduce its own training labels. This self-check is not an
// independent accuracy claim; use TrainAndEvaluate before promotion/export.
func (s *Store) TrainModel(ctx context.Context, site tci.Site, options TrainOptions) (*captcha.Model, TrainingReport, error) {
	if ctx == nil {
		return nil, TrainingReport{}, captcha.ErrInvalidContext
	}
	profile, err := resolveTrainingProfile(site, options.Profile)
	if err != nil {
		return nil, TrainingReport{}, err
	}
	if options.ModelID == "" {
		options.ModelID = profile.Name + "-trained-v2"
	}
	if options.FeatureWidth == 0 {
		options.FeatureWidth = 24
	}
	if options.FeatureHeight == 0 {
		options.FeatureHeight = 32
	}
	if options.Preprocess == (captcha.PreprocessConfig{}) {
		options.Preprocess = captcha.DefaultPreprocessConfig()
	}
	if options.MinMargin == 0 {
		options.MinMargin = 0.02
	}
	if options.AmbiguityTolerance == 0 {
		options.AmbiguityTolerance = 1e-6
	}
	if options.MaxTemplatesPerLabel == 0 {
		options.MaxTemplatesPerLabel = 64
	}
	if options.MinimumExamplesPerLabel == 0 {
		options.MinimumExamplesPerLabel = 1
	}
	if options.FeatureWidth <= 0 || options.FeatureHeight <= 0 ||
		options.FeatureWidth > 128 || options.FeatureHeight > 128 ||
		options.MinMargin < 0 || options.MinMargin > 1 || math.IsNaN(options.MinMargin) || math.IsInf(options.MinMargin, 0) ||
		options.AmbiguityTolerance < 0 || math.IsNaN(options.AmbiguityTolerance) ||
		math.IsInf(options.AmbiguityTolerance, 0) || options.MaxTemplatesPerLabel <= 0 ||
		options.MaxTemplatesPerLabel > 4096 || options.MinimumExamplesPerLabel <= 0 {
		return nil, TrainingReport{}, errors.New("invalid training options")
	}

	records := append([]Record(nil), options.snapshotRecords...)
	if options.snapshotRecords == nil {
		records, err = s.Records()
		if err != nil {
			return nil, TrainingReport{}, err
		}
	}
	images := make([]trainingImage, 0)
	for _, record := range records {
		if record.Site != site {
			continue
		}
		if options.selectedImageSHA256 != nil {
			if _, selected := options.selectedImageSHA256[record.ImageSHA256]; !selected {
				continue
			}
		}
		if err := ctx.Err(); err != nil {
			return nil, TrainingReport{}, err
		}
		label, err := captcha.ValidateAnswer(record.LabelASCII, profile)
		if err != nil {
			return nil, TrainingReport{}, fmt.Errorf("label %s does not match training profile: %w", record.ImageSHA256, err)
		}
		record.LabelASCII = label
		s.mu.Lock()
		_, data, err := s.readStoredImage(Image{
			SHA256:     record.ImageSHA256,
			File:       record.ImageFile,
			Site:       record.Site,
			CapturedAt: record.CapturedAt,
		})
		s.mu.Unlock()
		if err != nil {
			return nil, TrainingReport{}, fmt.Errorf("verify training image %s: %w", record.ImageSHA256, err)
		}
		images = append(images, trainingImage{record: record, data: data})
	}
	if len(images) == 0 {
		return nil, TrainingReport{}, errors.New("no fully labeled images are available for the selected site")
	}
	sort.Slice(images, func(i, j int) bool { return images[i].record.ImageSHA256 < images[j].record.ImageSHA256 })

	extracted := make([]extractedTemplate, 0)
	for _, item := range images {
		if err := ctx.Err(); err != nil {
			return nil, TrainingReport{}, err
		}
		decoded, _, err := captcha.DecodeImage(captcha.Challenge{Site: site, Image: item.data, Profile: profile})
		if err != nil {
			return nil, TrainingReport{}, fmt.Errorf("decode training image %s: %w", item.record.ImageSHA256, err)
		}
		processed, err := captcha.PreprocessImage(decoded, options.Preprocess)
		if err != nil {
			return nil, TrainingReport{}, fmt.Errorf("preprocess training image %s: %w", item.record.ImageSHA256, err)
		}
		labels := []rune(item.record.LabelASCII)
		plans, err := captcha.SegmentationPlans(processed, len(labels))
		if err != nil {
			return nil, TrainingReport{}, fmt.Errorf("segment training image %s: %w", item.record.ImageSHA256, err)
		}
		candidate, err := chooseTrainingCandidate(plans, options.FeatureWidth, options.FeatureHeight, options.AmbiguityTolerance)
		if err != nil {
			return nil, TrainingReport{}, fmt.Errorf("training image %s: %w", item.record.ImageSHA256, err)
		}
		for index, features := range candidate.features {
			extracted = append(extracted, extractedTemplate{
				label: string(labels[index]), features: features, imageSHA: item.record.ImageSHA256,
				fingerprint: featureFingerprint(features),
			})
		}
	}

	sort.Slice(extracted, func(i, j int) bool {
		if extracted[i].label != extracted[j].label {
			return extracted[i].label < extracted[j].label
		}
		if extracted[i].imageSHA != extracted[j].imageSHA {
			return extracted[i].imageSHA < extracted[j].imageSHA
		}
		return extracted[i].fingerprint < extracted[j].fingerprint
	})
	report := TrainingReport{
		Site: site, Images: len(images), ExamplesPerLabel: make(map[string]int), TemplatesPerLabel: make(map[string]int),
	}
	templates := make([]captcha.GlyphTemplate, 0, len(extracted))
	seen := make(map[string]struct{})
	for _, entry := range extracted {
		report.ExamplesPerLabel[entry.label]++
		key := entry.label + ":" + entry.fingerprint
		if _, duplicate := seen[key]; duplicate || report.TemplatesPerLabel[entry.label] >= options.MaxTemplatesPerLabel {
			continue
		}
		seen[key] = struct{}{}
		report.TemplatesPerLabel[entry.label]++
		templates = append(templates, captcha.GlyphTemplate{Label: entry.label, Features: entry.features})
	}
	report.Templates = len(templates)
	missing := make([]string, 0)
	for _, character := range profile.Charset {
		label := string(character)
		if report.ExamplesPerLabel[label] < options.MinimumExamplesPerLabel || report.TemplatesPerLabel[label] == 0 {
			missing = append(missing, label)
		}
	}
	if len(missing) > 0 {
		return nil, report, fmt.Errorf("training coverage is incomplete; missing labels: %s", strings.Join(missing, ","))
	}
	model := &captcha.Model{
		FormatVersion: captcha.ModelFormatVersion,
		ID:            options.ModelID,
		Profile:       profile,
		FeatureWidth:  options.FeatureWidth,
		FeatureHeight: options.FeatureHeight,
		Preprocess:    options.Preprocess,
		MinMargin:     options.MinMargin,
		Templates:     templates,
	}
	if err := model.Validate(); err != nil {
		return nil, report, fmt.Errorf("validate trained model: %w", err)
	}
	if !options.SkipSelfCheck {
		solver, err := captcha.NewModelSolver(model)
		if err != nil {
			return nil, report, fmt.Errorf("construct trained model solver: %w", err)
		}
		for _, item := range images {
			result, err := solver.Solve(ctx, captcha.Challenge{Site: site, Image: item.data, Profile: profile})
			if err != nil || result.Text != item.record.LabelASCII {
				return nil, report, fmt.Errorf("trained model failed self-check for %s", item.record.ImageSHA256)
			}
		}
	}
	return model, report, nil
}

func resolveTrainingProfile(site tci.Site, override captcha.Profile) (captcha.Profile, error) {
	base, err := profileForSite(site)
	if err != nil {
		return captcha.Profile{}, err
	}
	profile := base
	if override.Name != "" {
		if override.Name != base.Name || override.Width != base.Width || override.Height != base.Height ||
			override.MaxImageBytes != base.MaxImageBytes || override.MaxPixels != base.MaxPixels {
			return captcha.Profile{}, errors.New("training profile does not match site's image contract")
		}
		profile = override
	}
	if err := profile.Validate(); err != nil {
		return captcha.Profile{}, err
	}
	return profile, nil
}

type trainingCandidate struct {
	features  [][]float64
	quality   float64
	signature string
	key       string
}

func chooseTrainingCandidate(plans []captcha.SegmentationPlan, featureWidth, featureHeight int, tolerance float64) (trainingCandidate, error) {
	candidates := make([]trainingCandidate, 0, len(plans))
	for _, plan := range plans {
		candidate, err := extractCandidate(plan, featureWidth, featureHeight)
		if err == nil {
			candidates = append(candidates, candidate)
		}
	}
	if len(candidates) == 0 {
		return trainingCandidate{}, errors.New("no segmentation yielded complete glyphs")
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].quality == candidates[j].quality {
			return candidates[i].key < candidates[j].key
		}
		return candidates[i].quality < candidates[j].quality
	})
	best := candidates[0]
	for _, alternative := range candidates[1:] {
		if alternative.signature == best.signature {
			continue
		}
		if alternative.quality-best.quality <= tolerance {
			return trainingCandidate{}, errors.New("segmentation is ambiguous")
		}
		break
	}
	return best, nil
}

func extractCandidate(plan captcha.SegmentationPlan, featureWidth, featureHeight int) (trainingCandidate, error) {
	result := trainingCandidate{features: make([][]float64, 0, len(plan.Segments)), key: plan.Source}
	counts := make([]float64, 0, len(plan.Segments))
	cutInk := 0
	for index, region := range plan.Segments {
		features, err := captcha.GlyphFeatures(plan.Mask, region, featureWidth, featureHeight)
		if err != nil {
			return trainingCandidate{}, err
		}
		result.features = append(result.features, features)
		foreground := 0
		for y := region.Min.Y; y < region.Max.Y; y++ {
			for x := region.Min.X; x < region.Max.X; x++ {
				if plan.Mask.At(x, y) {
					foreground++
				}
			}
		}
		counts = append(counts, float64(foreground))
		result.key += fmt.Sprintf(":%d", region.Max.X)
		if index < len(plan.Segments)-1 {
			boundary := region.Max.X
			for y := region.Min.Y; y < region.Max.Y; y++ {
				if plan.Mask.At(boundary-1, y) || plan.Mask.At(boundary, y) {
					cutInk++
				}
			}
		}
	}
	mean := 0.0
	for _, count := range counts {
		mean += count
	}
	mean /= float64(len(counts))
	if mean == 0 {
		return trainingCandidate{}, errors.New("empty segmentation")
	}
	variance := 0.0
	for _, count := range counts {
		delta := count - mean
		variance += delta * delta
	}
	variance /= float64(len(counts))
	result.quality = math.Sqrt(variance)/mean + float64(cutInk)/float64(max(1, plan.Mask.Height*len(plan.Segments)))
	if plan.Source == captcha.SegmentationRaw {
		result.quality += 0.001
	}
	var signature strings.Builder
	for _, features := range result.features {
		signature.WriteString(featureFingerprint(features))
	}
	result.signature = signature.String()
	return result, nil
}

func featureFingerprint(features []float64) string {
	hash := sha256.New()
	var encoded [8]byte
	for _, value := range features {
		binary.LittleEndian.PutUint64(encoded[:], math.Float64bits(value))
		_, _ = hash.Write(encoded[:])
	}
	return hex.EncodeToString(hash.Sum(nil))
}

// WriteModelJSON emits deterministic, indented JSON for a validated model.
func WriteModelJSON(writer io.Writer, model *captcha.Model) error {
	if writer == nil {
		return errors.New("model writer is nil")
	}
	if err := model.Validate(); err != nil {
		return err
	}
	encoder := json.NewEncoder(writer)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	return encoder.Encode(model)
}

// ExportModelJSON atomically creates a new mode-0600 JSON file. It refuses to
// overwrite an existing path.
func ExportModelJSON(path string, model *captcha.Model) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("model output path is empty")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("resolve model output: %w", err)
	}
	if _, err := os.Lstat(abs); err == nil {
		return errors.New("model output already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect model output: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		return fmt.Errorf("create model output directory: %w", err)
	}
	temporary, err := os.CreateTemp(filepath.Dir(abs), ".tci-model-*.json")
	if err != nil {
		return fmt.Errorf("create temporary model: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("set model permissions: %w", err)
	}
	if err := WriteModelJSON(temporary, model); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync model: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close model: %w", err)
	}
	// A hard link publishes the fully synced inode and fails atomically when
	// the destination already exists; unlike Rename it cannot overwrite on
	// Unix. The temporary file is in the same directory/filesystem.
	if err := os.Link(temporaryPath, abs); err != nil {
		return fmt.Errorf("publish model: %w", err)
	}
	return nil
}

func max(left, right int) int {
	if left > right {
		return left
	}
	return right
}
