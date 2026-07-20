package dataset

import (
	"bytes"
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
	"unicode"

	tci "github.com/atomicdeploy/tci-captcha"
	"github.com/atomicdeploy/tci-captcha/captcha"
)

const (
	EvaluationSchemaVersion = 2
	defaultHoldoutPercent   = 20
	defaultSplitSeed        = "tci-captcha-holdout-v1"
	maxEvaluationBytes      = 16 << 20

	// ProductionMinimumHoldoutImages is the minimum independent holdout size
	// accepted by the runtime model loader.
	ProductionMinimumHoldoutImages = 200
	// ProductionMinimumExactStringAccuracy is the minimum exact CAPTCHA
	// accuracy accepted by the runtime model loader.
	ProductionMinimumExactStringAccuracy = 0.995
	// ProductionMinimumCharacterAccuracy is the minimum per-character
	// accuracy accepted by the runtime model loader.
	ProductionMinimumCharacterAccuracy = 0.999
	// ProductionMaximumAbstentionRate requires a promoted runtime model to
	// have no abstentions in its independent holdout.
	ProductionMaximumAbstentionRate = 0.0
)

var ErrEvaluationThreshold = errors.New("holdout evaluation did not meet promotion thresholds")

// HoldoutOptions controls a deterministic, image-digest-based split and the
// minimum independent evaluation required before a trained model is returned
// as promotable. Zero values receive the documented conservative defaults.
type HoldoutOptions struct {
	HoldoutPercent             int
	SplitSeed                  string
	MinimumHoldoutImages       int
	MinimumExactStringAccuracy float64
	MinimumCharacterAccuracy   float64
	MaximumAbstentionRate      float64
}

// EvaluationThresholds records the promotion policy applied to a report.
type EvaluationThresholds struct {
	MinimumHoldoutImages       int     `json:"minimum_holdout_images"`
	MinimumExactStringAccuracy float64 `json:"minimum_exact_string_accuracy"`
	MinimumCharacterAccuracy   float64 `json:"minimum_character_accuracy"`
	MaximumAbstentionRate      float64 `json:"maximum_abstention_rate"`
}

// DigestSplit makes the evaluation population independently reproducible.
// A digest appears in exactly one of TrainingDigests and HoldoutDigests.
type DigestSplit struct {
	Algorithm         string   `json:"algorithm"`
	Seed              string   `json:"seed"`
	HoldoutPercent    int      `json:"holdout_percent"`
	GroundTruthSHA256 string   `json:"ground_truth_sha256"`
	TrainingDigests   []string `json:"training_digests"`
	HoldoutDigests    []string `json:"holdout_digests"`
}

// ProfileEvaluation contains actionable accuracy and abstention metrics for
// one portal-specific CAPTCHA profile.
type ProfileEvaluation struct {
	Images              int     `json:"images"`
	Accepted            int     `json:"accepted"`
	Abstentions         int     `json:"abstentions"`
	AbstentionRate      float64 `json:"abstention_rate"`
	ExactMatches        int     `json:"exact_matches"`
	ExactStringAccuracy float64 `json:"exact_string_accuracy"`
	Characters          int     `json:"characters"`
	CharacterMatches    int     `json:"character_matches"`
	CharacterAccuracy   float64 `json:"character_accuracy"`
}

// EvaluationReport is generated only from images excluded from training.
// Profiles is keyed by profile name so reports from multiple portal-specific
// runs can be combined without silently mixing incompatible contracts.
type EvaluationReport struct {
	Schema        int                          `json:"schema"`
	Site          tci.Site                     `json:"site"`
	Profile       captcha.Profile              `json:"profile"`
	ProfileSHA256 string                       `json:"profile_sha256"`
	ModelID       string                       `json:"model_id"`
	ModelSHA256   string                       `json:"model_sha256"`
	Split         DigestSplit                  `json:"split"`
	Thresholds    EvaluationThresholds         `json:"thresholds"`
	Profiles      map[string]ProfileEvaluation `json:"profiles"`
	Passed        bool                         `json:"passed"`
}

// TrainAndEvaluate partitions the latest labels by a stable salted hash of
// site and original image digest. Only the training partition is passed to
// TrainModel; every reported metric is calculated from the disjoint holdout.
func (s *Store) TrainAndEvaluate(
	ctx context.Context,
	site tci.Site,
	trainOptions TrainOptions,
	holdoutOptions HoldoutOptions,
) (*captcha.Model, TrainingReport, EvaluationReport, error) {
	if ctx == nil {
		return nil, TrainingReport{}, EvaluationReport{}, captcha.ErrInvalidContext
	}
	profile, err := resolveTrainingProfile(site, trainOptions.Profile)
	if err != nil {
		return nil, TrainingReport{}, EvaluationReport{}, err
	}
	holdoutOptions, thresholds, err := normalizeHoldoutOptions(holdoutOptions)
	if err != nil {
		return nil, TrainingReport{}, EvaluationReport{}, err
	}
	records, err := s.Records()
	if err != nil {
		return nil, TrainingReport{}, EvaluationReport{}, err
	}
	training, holdout, split, err := splitRecords(ctx, records, site, profile, holdoutOptions)
	if err != nil {
		return nil, TrainingReport{}, EvaluationReport{}, err
	}
	selected := make(map[string]struct{}, len(training))
	for _, record := range training {
		selected[record.ImageSHA256] = struct{}{}
	}
	trainOptions.selectedImageSHA256 = selected
	trainOptions.snapshotRecords = append([]Record(nil), records...)
	model, trainingReport, err := s.TrainModel(ctx, site, trainOptions)
	if err != nil {
		return nil, trainingReport, EvaluationReport{}, err
	}
	report, err := s.evaluateHoldout(ctx, site, profile, model, holdout, split, thresholds)
	if err != nil {
		return nil, trainingReport, report, err
	}
	return model, trainingReport, report, nil
}

func normalizeHoldoutOptions(options HoldoutOptions) (HoldoutOptions, EvaluationThresholds, error) {
	if options.HoldoutPercent == 0 {
		options.HoldoutPercent = defaultHoldoutPercent
	}
	if options.SplitSeed == "" {
		options.SplitSeed = defaultSplitSeed
	}
	if options.MinimumExactStringAccuracy == 0 {
		options.MinimumExactStringAccuracy = ProductionMinimumExactStringAccuracy
	}
	if options.MinimumCharacterAccuracy == 0 {
		options.MinimumCharacterAccuracy = ProductionMinimumCharacterAccuracy
	}
	if options.MinimumHoldoutImages == 0 {
		options.MinimumHoldoutImages = ProductionMinimumHoldoutImages
	}
	if options.HoldoutPercent < 1 || options.HoldoutPercent > 99 || !validSplitSeed(options.SplitSeed) ||
		options.MinimumHoldoutImages < 1 || options.MinimumHoldoutImages > 1_000_000 ||
		!validRate(options.MinimumExactStringAccuracy) ||
		!validRate(options.MinimumCharacterAccuracy) || !validRate(options.MaximumAbstentionRate) {
		return HoldoutOptions{}, EvaluationThresholds{}, errors.New("invalid holdout options")
	}
	return options, EvaluationThresholds{
		MinimumHoldoutImages:       options.MinimumHoldoutImages,
		MinimumExactStringAccuracy: options.MinimumExactStringAccuracy,
		MinimumCharacterAccuracy:   options.MinimumCharacterAccuracy,
		MaximumAbstentionRate:      options.MaximumAbstentionRate,
	}, nil
}

func validRate(value float64) bool {
	return value >= 0 && value <= 1 && !math.IsNaN(value) && !math.IsInf(value, 0)
}

func validSplitSeed(value string) bool {
	if value == "" || len(value) > 128 || strings.TrimSpace(value) != value {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func splitRecords(
	ctx context.Context,
	records []Record,
	site tci.Site,
	profile captcha.Profile,
	options HoldoutOptions,
) (training, holdout []Record, split DigestSplit, err error) {
	split = DigestSplit{Algorithm: "sha256-percent-v1", Seed: options.SplitSeed, HoldoutPercent: options.HoldoutPercent}
	for _, record := range records {
		if record.Site != site {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, nil, DigestSplit{}, err
		}
		label, err := captcha.ValidateAnswer(record.LabelASCII, profile)
		if err != nil {
			return nil, nil, DigestSplit{}, fmt.Errorf("label %s does not match evaluation profile: %w", record.ImageSHA256, err)
		}
		record.LabelASCII = label
		if holdoutBucket(site, record.ImageSHA256, options.SplitSeed) < options.HoldoutPercent {
			holdout = append(holdout, record)
			split.HoldoutDigests = append(split.HoldoutDigests, record.ImageSHA256)
		} else {
			training = append(training, record)
			split.TrainingDigests = append(split.TrainingDigests, record.ImageSHA256)
		}
	}
	if len(training) == 0 || len(holdout) == 0 {
		return nil, nil, DigestSplit{}, fmt.Errorf("digest split produced %d training and %d holdout images; collect more labels or choose a different split seed/percentage", len(training), len(holdout))
	}
	sort.Strings(split.TrainingDigests)
	sort.Strings(split.HoldoutDigests)
	groundTruthSHA256, err := groundTruthDigest(profile, training, holdout)
	if err != nil {
		return nil, nil, DigestSplit{}, err
	}
	split.GroundTruthSHA256 = groundTruthSHA256
	return training, holdout, split, nil
}

func groundTruthDigest(profile captcha.Profile, training, holdout []Record) (string, error) {
	records := append(append([]Record(nil), training...), holdout...)
	sort.Slice(records, func(i, j int) bool {
		if records[i].Site == records[j].Site {
			return records[i].ImageSHA256 < records[j].ImageSHA256
		}
		return records[i].Site < records[j].Site
	})
	hash := sha256.New()
	_, _ = io.WriteString(hash, "tci-captcha-ground-truth-v2\x00")
	profileJSON, err := json.Marshal(profile)
	if err != nil {
		return "", fmt.Errorf("encode ground-truth profile: %w", err)
	}
	_, _ = hash.Write(profileJSON)
	_, _ = io.WriteString(hash, "\x00")
	for _, record := range records {
		_, _ = io.WriteString(hash, string(record.Site))
		_, _ = io.WriteString(hash, "\x00")
		_, _ = io.WriteString(hash, record.ImageSHA256)
		_, _ = io.WriteString(hash, "\x00")
		_, _ = io.WriteString(hash, record.LabelASCII)
		_, _ = io.WriteString(hash, "\x00")
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func holdoutBucket(site tci.Site, digest, seed string) int {
	hash := sha256.New()
	_, _ = io.WriteString(hash, "tci-captcha-holdout\x00")
	_, _ = io.WriteString(hash, string(site))
	_, _ = io.WriteString(hash, "\x00")
	_, _ = io.WriteString(hash, seed)
	_, _ = io.WriteString(hash, "\x00")
	_, _ = io.WriteString(hash, digest)
	sum := hash.Sum(nil)
	return int(binary.BigEndian.Uint64(sum[:8]) % 100)
}

func (s *Store) evaluateHoldout(
	ctx context.Context,
	site tci.Site,
	profile captcha.Profile,
	model *captcha.Model,
	holdout []Record,
	split DigestSplit,
	thresholds EvaluationThresholds,
) (EvaluationReport, error) {
	if err := model.Validate(); err != nil {
		return EvaluationReport{}, err
	}
	metrics := ProfileEvaluation{}
	solver, err := captcha.NewModelSolver(model)
	if err != nil {
		return EvaluationReport{}, err
	}
	for _, record := range holdout {
		if err := ctx.Err(); err != nil {
			return EvaluationReport{}, err
		}
		s.mu.Lock()
		_, data, err := s.readStoredImage(Image{
			SHA256: record.ImageSHA256, File: record.ImageFile, Site: record.Site, CapturedAt: record.CapturedAt,
		})
		s.mu.Unlock()
		if err != nil {
			return EvaluationReport{}, fmt.Errorf("verify holdout image %s: %w", record.ImageSHA256, err)
		}
		metrics.Images++
		truth := []rune(record.LabelASCII)
		metrics.Characters += len(truth)
		result, solveErr := solver.Solve(ctx, captcha.Challenge{Site: site, Image: data, Profile: profile})
		if solveErr != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return EvaluationReport{}, ctxErr
			}
			if !errors.Is(solveErr, tci.ErrLowConfidence) && !errors.Is(solveErr, captcha.ErrSolverUnavailable) {
				return EvaluationReport{}, fmt.Errorf("evaluate holdout image %s: %w", record.ImageSHA256, solveErr)
			}
			metrics.Abstentions++
			continue
		}
		metrics.Accepted++
		if result.Text == record.LabelASCII {
			metrics.ExactMatches++
		}
		prediction := []rune(result.Text)
		for index := 0; index < len(truth) && index < len(prediction); index++ {
			if truth[index] == prediction[index] {
				metrics.CharacterMatches++
			}
		}
	}
	metrics.ExactStringAccuracy = ratio(metrics.ExactMatches, metrics.Images)
	metrics.CharacterAccuracy = ratio(metrics.CharacterMatches, metrics.Characters)
	metrics.AbstentionRate = ratio(metrics.Abstentions, metrics.Images)
	modelSHA256, err := modelDigest(model)
	if err != nil {
		return EvaluationReport{}, err
	}
	profileSHA256, err := profileDigest(profile)
	if err != nil {
		return EvaluationReport{}, err
	}
	report := EvaluationReport{
		Schema: EvaluationSchemaVersion, Site: site, Profile: profile, ProfileSHA256: profileSHA256,
		ModelID: model.ID, ModelSHA256: modelSHA256,
		Split: split, Thresholds: thresholds,
		Profiles: map[string]ProfileEvaluation{profile.Name: metrics},
	}
	report.Passed = metrics.Images >= thresholds.MinimumHoldoutImages &&
		metrics.ExactStringAccuracy >= thresholds.MinimumExactStringAccuracy &&
		metrics.CharacterAccuracy >= thresholds.MinimumCharacterAccuracy &&
		metrics.AbstentionRate <= thresholds.MaximumAbstentionRate
	if !report.Passed {
		return report, fmt.Errorf("%w: holdout %d/%d, exact %.4f, character %.4f, abstention %.4f", ErrEvaluationThreshold,
			metrics.Images, thresholds.MinimumHoldoutImages, metrics.ExactStringAccuracy, metrics.CharacterAccuracy, metrics.AbstentionRate)
	}
	return report, nil
}

func ratio(numerator, denominator int) float64 {
	if denominator == 0 {
		return 0
	}
	return float64(numerator) / float64(denominator)
}

func modelDigest(model *captcha.Model) (string, error) {
	hash := sha256.New()
	if err := WriteModelJSON(hash, model); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func profileDigest(profile captcha.Profile) (string, error) {
	encoded, err := json.Marshal(profile)
	if err != nil {
		return "", fmt.Errorf("encode evaluation profile: %w", err)
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}

// Validate checks report structure, digest partitioning, metric arithmetic,
// and the recorded promotion decision.
func (report EvaluationReport) Validate() error {
	if report.Schema != EvaluationSchemaVersion || strings.TrimSpace(report.ModelID) == "" ||
		!validSHA(report.ProfileSHA256) || !validSHA(report.ModelSHA256) ||
		(report.Site != tci.SiteInternet && report.Site != tci.SiteFTTH) ||
		report.Split.Algorithm != "sha256-percent-v1" || !validSplitSeed(report.Split.Seed) || report.Split.HoldoutPercent < 1 ||
		report.Split.HoldoutPercent > 99 || !validSHA(report.Split.GroundTruthSHA256) || len(report.Split.TrainingDigests) == 0 ||
		len(report.Split.HoldoutDigests) == 0 || len(report.Profiles) != 1 ||
		report.Thresholds.MinimumHoldoutImages < 1 || report.Thresholds.MinimumHoldoutImages > 1_000_000 ||
		!validRate(report.Thresholds.MinimumExactStringAccuracy) ||
		!validRate(report.Thresholds.MinimumCharacterAccuracy) || !validRate(report.Thresholds.MaximumAbstentionRate) {
		return errors.New("invalid evaluation report")
	}
	if err := report.Profile.Validate(); err != nil {
		return errors.New("evaluation report profile is invalid")
	}
	profileSHA256, err := profileDigest(report.Profile)
	if err != nil || profileSHA256 != report.ProfileSHA256 {
		return errors.New("evaluation report profile digest mismatch")
	}
	seen := make(map[string]struct{}, len(report.Split.TrainingDigests)+len(report.Split.HoldoutDigests))
	for partitionIndex, partition := range [][]string{report.Split.TrainingDigests, report.Split.HoldoutDigests} {
		if !sort.StringsAreSorted(partition) {
			return errors.New("evaluation digests are not sorted")
		}
		for _, digest := range partition {
			if !validSHA(digest) {
				return errors.New("evaluation contains an invalid digest")
			}
			if _, duplicate := seen[digest]; duplicate {
				return errors.New("evaluation digest partitions overlap")
			}
			assignedToHoldout := holdoutBucket(report.Site, digest, report.Split.Seed) < report.Split.HoldoutPercent
			if assignedToHoldout != (partitionIndex == 1) {
				return errors.New("evaluation digest is in the wrong deterministic partition")
			}
			seen[digest] = struct{}{}
		}
	}
	expectedProfile := captcha.LegacyProfileName
	if report.Site == tci.SiteFTTH {
		expectedProfile = captcha.FTTHProfileName
	}
	if report.Profile.Name != expectedProfile {
		return errors.New("evaluation report profile does not match site")
	}
	metrics, exists := report.Profiles[report.Profile.Name]
	if !exists || metrics.Images != len(report.Split.HoldoutDigests) || metrics.Images <= 0 ||
		metrics.Accepted < 0 || metrics.Abstentions < 0 || metrics.Accepted+metrics.Abstentions != metrics.Images ||
		metrics.ExactMatches < 0 || metrics.ExactMatches > metrics.Accepted || metrics.Characters <= 0 ||
		metrics.CharacterMatches < 0 || metrics.CharacterMatches > metrics.Characters ||
		!sameRate(metrics.ExactStringAccuracy, ratio(metrics.ExactMatches, metrics.Images)) ||
		!sameRate(metrics.CharacterAccuracy, ratio(metrics.CharacterMatches, metrics.Characters)) ||
		!sameRate(metrics.AbstentionRate, ratio(metrics.Abstentions, metrics.Images)) {
		return errors.New("evaluation metrics are inconsistent")
	}
	passed := metrics.Images >= report.Thresholds.MinimumHoldoutImages &&
		metrics.ExactStringAccuracy >= report.Thresholds.MinimumExactStringAccuracy &&
		metrics.CharacterAccuracy >= report.Thresholds.MinimumCharacterAccuracy &&
		metrics.AbstentionRate <= report.Thresholds.MaximumAbstentionRate
	if report.Passed != passed {
		return errors.New("evaluation promotion decision is inconsistent")
	}
	return nil
}

// LoadEvaluationJSONReader reads and strictly validates one bounded,
// versioned evaluation report. Unknown fields, trailing JSON values,
// unsupported versions, and internally inconsistent metrics fail closed.
func LoadEvaluationJSONReader(reader io.Reader) (*EvaluationReport, error) {
	if reader == nil {
		return nil, errors.New("evaluation reader is nil")
	}
	data, err := io.ReadAll(io.LimitReader(reader, maxEvaluationBytes+1))
	if err != nil {
		return nil, fmt.Errorf("evaluation stream could not be read: %w", err)
	}
	if len(data) == 0 || len(data) > maxEvaluationBytes {
		return nil, errors.New("evaluation report size is invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var report EvaluationReport
	if err := decoder.Decode(&report); err != nil {
		return nil, fmt.Errorf("evaluation JSON could not be decoded: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, errors.New("evaluation report contains trailing JSON")
	}
	if err := report.Validate(); err != nil {
		return nil, err
	}
	return &report, nil
}

// ValidateModelEvaluationBundle verifies that model and report are an exact
// internally consistent pair and that both the recorded policy and measured
// holdout results meet the fixed production floor. SHA-256 binding detects
// accidental substitution or corruption; it is not provenance or a digital
// signature and does not make an untrusted report trustworthy.
func ValidateModelEvaluationBundle(model *captcha.Model, report *EvaluationReport) error {
	if err := model.Validate(); err != nil {
		return err
	}
	if report == nil {
		return errors.New("evaluation report is nil")
	}
	if err := report.Validate(); err != nil {
		return err
	}
	modelSHA256, err := modelDigest(model)
	if err != nil {
		return err
	}
	if !report.Passed || report.ModelID != model.ID || report.ModelSHA256 != modelSHA256 {
		return errors.New("model and passing evaluation report do not match")
	}
	if report.Profile != model.Profile {
		return errors.New("model and evaluation profiles do not match")
	}
	metrics, ok := report.Profiles[model.Profile.Name]
	if !ok {
		return errors.New("model profile is absent from evaluation report")
	}
	if report.Thresholds.MinimumHoldoutImages < ProductionMinimumHoldoutImages ||
		report.Thresholds.MinimumExactStringAccuracy < ProductionMinimumExactStringAccuracy ||
		report.Thresholds.MinimumCharacterAccuracy < ProductionMinimumCharacterAccuracy ||
		report.Thresholds.MaximumAbstentionRate > ProductionMaximumAbstentionRate {
		return errors.New("evaluation report uses weaker than production promotion gates")
	}
	if metrics.Images < ProductionMinimumHoldoutImages ||
		metrics.ExactStringAccuracy < ProductionMinimumExactStringAccuracy ||
		metrics.CharacterAccuracy < ProductionMinimumCharacterAccuracy ||
		metrics.AbstentionRate > ProductionMaximumAbstentionRate {
		return fmt.Errorf("%w: evaluation results are below the production floor", ErrEvaluationThreshold)
	}
	return nil
}

func sameRate(left, right float64) bool {
	return validRate(left) && math.Abs(left-right) <= 1e-12
}

// WriteEvaluationJSON emits deterministic, indented JSON for a generated
// holdout report.
func WriteEvaluationJSON(writer io.Writer, report EvaluationReport) error {
	if writer == nil {
		return errors.New("evaluation writer is nil")
	}
	if err := report.Validate(); err != nil {
		return err
	}
	encoder := json.NewEncoder(writer)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	return encoder.Encode(report)
}

// ExportEvaluationJSON atomically creates a new mode-0600 report and refuses
// to overwrite an existing path.
func ExportEvaluationJSON(path string, report EvaluationReport) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("evaluation output path is empty")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("resolve evaluation output: %w", err)
	}
	if _, err := os.Lstat(abs); err == nil {
		return errors.New("evaluation output already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect evaluation output: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		return fmt.Errorf("create evaluation output directory: %w", err)
	}
	temporary, err := os.CreateTemp(filepath.Dir(abs), ".tci-evaluation-*.json")
	if err != nil {
		return fmt.Errorf("create temporary evaluation: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("set evaluation permissions: %w", err)
	}
	if err := WriteEvaluationJSON(temporary, report); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync evaluation: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close evaluation: %w", err)
	}
	if err := os.Link(temporaryPath, abs); err != nil {
		return fmt.Errorf("publish evaluation: %w", err)
	}
	return nil
}

// ExportValidatedBundle publishes a production-gated report first and the
// matching model second. The model path is therefore the promotion commit
// marker: a report failure can never expose a model, and a model-publication
// failure rolls the newly created report back. Both destinations must be
// absent.
func ExportValidatedBundle(modelPath, reportPath string, model *captcha.Model, report EvaluationReport) error {
	if err := ValidateModelEvaluationBundle(model, &report); err != nil {
		return err
	}
	if strings.TrimSpace(modelPath) == "" || strings.TrimSpace(reportPath) == "" {
		return errors.New("bundle output path is empty")
	}
	modelAbs, err := filepath.Abs(modelPath)
	if err != nil {
		return fmt.Errorf("resolve model output: %w", err)
	}
	reportAbs, err := filepath.Abs(reportPath)
	if err != nil {
		return fmt.Errorf("resolve evaluation output: %w", err)
	}
	if modelAbs == reportAbs {
		return errors.New("model and evaluation outputs must be different files")
	}
	for _, target := range []string{modelAbs, reportAbs} {
		if _, err := os.Lstat(target); err == nil {
			return fmt.Errorf("bundle output already exists: %s", filepath.Base(target))
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("inspect bundle output: %w", err)
		}
	}
	if err := ExportEvaluationJSON(reportAbs, report); err != nil {
		return err
	}
	publishedReport, err := os.Lstat(reportAbs)
	if err != nil {
		_ = os.Remove(reportAbs)
		return fmt.Errorf("inspect published evaluation report: %w", err)
	}
	if err := ExportModelJSON(modelAbs, model); err != nil {
		if rollbackErr := removeIfSameFile(reportAbs, publishedReport); rollbackErr != nil {
			return errors.Join(err, fmt.Errorf("roll back evaluation report: %w", rollbackErr))
		}
		return err
	}
	return nil
}

func removeIfSameFile(path string, expected os.FileInfo) error {
	current, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !os.SameFile(current, expected) {
		return errors.New("evaluation report changed before rollback")
	}
	return os.Remove(path)
}
