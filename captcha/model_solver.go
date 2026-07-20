package captcha

import (
	"context"
	"errors"
	"fmt"
	"image"
	"math"
	"sort"

	tci "github.com/atomicdeploy/tci-captcha"
)

// ModelSolver runs the deterministic preprocessing, segmentation, and
// template classifier pipeline. No unvalidated model is embedded in this
// package; its zero value deliberately abstains with ErrLowConfidence.
type ModelSolver struct {
	model     *Model
	templates []normalizedTemplate
}

// NewModelSolver validates, deep-copies, and normalizes model into private
// immutable solver state. Later mutations of caller-owned model slices cannot
// affect inference.
func NewModelSolver(model *Model) (*ModelSolver, error) {
	owned, err := cloneNormalizedModel(model)
	if err != nil {
		return nil, err
	}
	return &ModelSolver{model: owned, templates: normalizedTemplates(owned)}, nil
}

// NewDefaultSolver returns an abstaining model solver. It exists so clients can
// wire a safe default while making it explicit that no field-validated TCI
// model currently ships with the library.
func NewDefaultSolver() Solver {
	return &ModelSolver{}
}

// Solve executes all permitted answer lengths and segmentation candidates,
// choosing the deterministic highest-scoring interpretation. Ambiguous or
// low-scoring interpretations return their Result together with
// tci.ErrLowConfidence and must not be submitted to a portal.
func (solver *ModelSolver) Solve(ctx context.Context, challenge Challenge) (Result, error) {
	if ctx == nil {
		return Result{}, ErrInvalidContext
	}
	profile, err := resolveProfile(challenge)
	if err != nil {
		return Result{}, err
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if solver == nil || solver.model == nil {
		return Result{Method: "model", Score: 0}, errors.Join(tci.ErrLowConfidence, ErrSolverUnavailable)
	}
	if err := validateModelForProfile(solver.model, profile); err != nil {
		return Result{}, err
	}
	decoded, _, err := DecodeImage(challenge)
	if err != nil {
		return Result{}, err
	}
	processed, err := PreprocessImage(decoded, solver.model.Preprocess)
	if err != nil {
		return Result{}, err
	}
	candidates := make([]classifiedCandidate, 0)
	for length := profile.MinLength; length <= profile.MaxLength; length++ {
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		segmentations, segmentErr := SegmentationPlans(processed, length)
		if segmentErr != nil {
			continue
		}
		for _, plan := range segmentations {
			candidate, classifyErr := classifySegments(plan.Mask, plan.Segments, solver.model, solver.templates)
			if classifyErr == nil {
				candidate.key = plan.Source + ":" + candidate.key
				candidates = append(candidates, candidate)
			}
		}
	}
	method := "model/" + solver.model.ID
	if len(candidates) == 0 {
		return Result{Method: method, Score: 0}, fmt.Errorf("%w: no classifiable segmentation", tci.ErrLowConfidence)
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].score == candidates[j].score {
			if candidates[i].text == candidates[j].text {
				return candidates[i].key < candidates[j].key
			}
			return candidates[i].text < candidates[j].text
		}
		return candidates[i].score > candidates[j].score
	})
	best := candidates[0]
	result := Result{Text: best.text, Score: best.score, Method: method}
	minimum := profile.MinScore
	margin := solver.model.MinMargin
	if margin == 0 {
		margin = 0.02
	}
	if best.score < minimum || best.minLabelMargin < margin {
		return result, fmt.Errorf("%w: model score or label margin is insufficient", tci.ErrLowConfidence)
	}
	for _, alternative := range candidates[1:] {
		if alternative.text != best.text {
			if best.score-alternative.score < margin {
				return result, fmt.Errorf("%w: competing segmentations are ambiguous", tci.ErrLowConfidence)
			}
			break
		}
	}
	return acceptedResult(result, profile)
}

type classifiedCandidate struct {
	text           string
	score          float64
	minLabelMargin float64
	key            string
}

func classifySegments(mask Mask, segments []image.Rectangle, model *Model, templates []normalizedTemplate) (classifiedCandidate, error) {
	result := classifiedCandidate{minLabelMargin: 1, key: segmentKey(segments)}
	totalScore := 0.0
	minimumScore := 1.0
	for _, segment := range segments {
		features, err := GlyphFeatures(mask, segment, model.FeatureWidth, model.FeatureHeight)
		if err != nil {
			return classifiedCandidate{}, err
		}
		label, score, second := classifyFeature(features, templates)
		if label == "" {
			return classifiedCandidate{}, ErrInvalidModel
		}
		result.text += label
		totalScore += score
		minimumScore = math.Min(minimumScore, score)
		result.minLabelMargin = math.Min(result.minLabelMargin, score-second)
	}
	if len(segments) == 0 {
		return classifiedCandidate{}, ErrInvalidImage
	}
	mean := totalScore / float64(len(segments))
	result.score = clamp01(mean*0.75 + minimumScore*0.25)
	return result, nil
}

func classifyFeature(features []float64, templates []normalizedTemplate) (label string, best, second float64) {
	byLabel := make(map[string]float64)
	for _, template := range templates {
		score := cosine(features, template.features)
		if existing, ok := byLabel[template.label]; !ok || score > existing {
			byLabel[template.label] = score
		}
	}
	labels := make([]string, 0, len(byLabel))
	for candidate := range byLabel {
		labels = append(labels, candidate)
	}
	sort.Strings(labels)
	for _, candidate := range labels {
		score := byLabel[candidate]
		if label == "" || score > best {
			second = best
			best = score
			label = candidate
		} else if score > second {
			second = score
		}
	}
	return label, clamp01(best), clamp01(second)
}

func cosine(left, right []float64) float64 {
	if len(left) != len(right) || len(left) == 0 {
		return 0
	}
	dot, leftNorm, rightNorm := 0.0, 0.0, 0.0
	for index := range left {
		dot += left[index] * right[index]
		leftNorm += left[index] * left[index]
		rightNorm += right[index] * right[index]
	}
	if leftNorm == 0 || rightNorm == 0 {
		return 0
	}
	return clamp01(dot / math.Sqrt(leftNorm*rightNorm))
}

func clamp01(value float64) float64 {
	return math.Max(0, math.Min(1, value))
}
