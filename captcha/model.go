package captcha

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"regexp"
	"sort"
	"unicode/utf8"
)

const (
	// ModelFormatVersion is the only JSON model schema understood by this
	// package. Unknown versions are rejected rather than guessed.
	ModelFormatVersion = 2
	maxModelBytes      = 16 << 20
)

var modelIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// GlyphTemplate stores one labeled, normalized feature vector. Multiple
// templates per label are supported and classification uses the closest one.
type GlyphTemplate struct {
	Label    string    `json:"label"`
	Features []float64 `json:"features"`
}

// Model is a portable, deterministic template model. It intentionally stores
// no executable code. Profile binds every relevant image, answer, and
// confidence constraint into the versioned artifact.
type Model struct {
	FormatVersion int              `json:"format_version"`
	ID            string           `json:"id"`
	Profile       Profile          `json:"profile"`
	FeatureWidth  int              `json:"feature_width"`
	FeatureHeight int              `json:"feature_height"`
	Preprocess    PreprocessConfig `json:"preprocess"`
	MinMargin     float64          `json:"min_margin"`
	Templates     []GlyphTemplate  `json:"templates"`
}

// Validate checks the schema, bound profile, alphabet completeness, feature
// bounds, and every numeric feature.
func (model *Model) Validate() error {
	if model == nil || model.FormatVersion != ModelFormatVersion ||
		!modelIDPattern.MatchString(model.ID) ||
		model.FeatureWidth <= 0 || model.FeatureWidth > 128 ||
		model.FeatureHeight <= 0 || model.FeatureHeight > 128 ||
		model.FeatureWidth*model.FeatureHeight > 16384 || len(model.Templates) < 2 ||
		len(model.Templates) > 4096 || len(model.Templates)*model.FeatureWidth*model.FeatureHeight > 4<<20 ||
		model.MinMargin < 0 || model.MinMargin > 1 ||
		math.IsNaN(model.MinMargin) || math.IsInf(model.MinMargin, 0) {
		return ErrInvalidModel
	}
	if err := model.Profile.Validate(); err != nil {
		return fmt.Errorf("%w: bound profile is invalid", ErrInvalidModel)
	}
	if err := model.Preprocess.validate(); err != nil {
		return err
	}
	allowed := make(map[string]struct{}, utf8.RuneCountInString(model.Profile.Charset))
	for _, character := range model.Profile.Charset {
		allowed[string(character)] = struct{}{}
	}
	present := make(map[string]struct{}, len(allowed))
	for _, template := range model.Templates {
		if utf8.RuneCountInString(template.Label) != 1 ||
			len(template.Features) != model.FeatureWidth*model.FeatureHeight {
			return ErrInvalidModel
		}
		if _, ok := allowed[template.Label]; !ok {
			return fmt.Errorf("%w: template label is outside bound profile", ErrInvalidModel)
		}
		present[template.Label] = struct{}{}
		if _, err := normalizeFeatureVector(template.Features); err != nil {
			return ErrInvalidModel
		}
	}
	for label := range allowed {
		if _, ok := present[label]; !ok {
			return fmt.Errorf("%w: bound profile charset is not completely modeled", ErrInvalidModel)
		}
	}
	return nil
}

// LoadModelJSON strictly parses a bounded versioned model. Unknown fields,
// trailing JSON values, unsupported versions, and invalid numeric data fail
// closed.
func LoadModelJSON(data []byte) (*Model, error) {
	if len(data) == 0 || len(data) > maxModelBytes {
		return nil, ErrInvalidModel
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var model Model
	if err := decoder.Decode(&model); err != nil {
		return nil, fmt.Errorf("%w: JSON could not be decoded", ErrInvalidModel)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing JSON value", ErrInvalidModel)
	}
	if err := model.Validate(); err != nil {
		return nil, err
	}
	// Preserve canonical artifact values exactly. Solver construction owns
	// normalization; changing vectors during loading would also change the
	// canonical SHA bound by the paired evaluation report.
	return cloneModel(&model)
}

// LoadModelJSONReader reads at most maxModelBytes+1 bytes from reader and then
// applies the same strict, versioned parser as LoadModelJSON. It is suitable
// for bounded loading from CLI-opened files and other untrusted streams.
func LoadModelJSONReader(reader io.Reader) (*Model, error) {
	if reader == nil {
		return nil, ErrInvalidModel
	}
	data, err := io.ReadAll(io.LimitReader(reader, maxModelBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: model stream could not be read", ErrInvalidModel)
	}
	return LoadModelJSON(data)
}

func validateModelForProfile(model *Model, profile Profile) error {
	if err := model.Validate(); err != nil {
		return err
	}
	if model.Profile != profile {
		return fmt.Errorf("%w: model profile mismatch", ErrInvalidModel)
	}
	return nil
}

type normalizedTemplate struct {
	label    string
	features []float64
}

func normalizedTemplates(model *Model) []normalizedTemplate {
	result := make([]normalizedTemplate, 0, len(model.Templates))
	for _, template := range model.Templates {
		// cloneNormalizedModel already normalized every vector. Copy it here so
		// lookup state cannot alias even the solver's private model copy.
		features := append([]float64(nil), template.Features...)
		result = append(result, normalizedTemplate{label: template.Label, features: features})
	}
	sort.SliceStable(result, func(i, j int) bool { return result[i].label < result[j].label })
	return result
}

func cloneNormalizedModel(model *Model) (*Model, error) {
	clone, err := cloneModel(model)
	if err != nil {
		return nil, err
	}
	for index, template := range clone.Templates {
		normalized, err := normalizeFeatureVector(template.Features)
		if err != nil {
			return nil, ErrInvalidModel
		}
		clone.Templates[index].Features = normalized
	}
	return clone, nil
}

func cloneModel(model *Model) (*Model, error) {
	if err := model.Validate(); err != nil {
		return nil, err
	}
	clone := *model
	clone.Templates = make([]GlyphTemplate, len(model.Templates))
	for index, template := range model.Templates {
		clone.Templates[index] = GlyphTemplate{
			Label:    template.Label,
			Features: append([]float64(nil), template.Features...),
		}
	}
	return &clone, nil
}
