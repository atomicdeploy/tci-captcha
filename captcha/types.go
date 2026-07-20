// Package captcha provides bounded, CGO-free CAPTCHA decoding and solver
// adapters for TCI's customer portals.
package captcha

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"unicode"
	"unicode/utf8"

	tci "github.com/atomicdeploy/tci-captcha"
)

const (
	// LegacyProfileName identifies internet.tci.ir's Persian-digit CAPTCHA.
	LegacyProfileName = "legacy"
	// FTTHProfileName identifies myftth.tci.ir's Securimage CAPTCHA.
	FTTHProfileName = "ftth"
	// SecurimageUpstreamDefaultCharset is the upstream mixed-case default.
	// TCI's deployed setting has not yet been verified from field labels.
	SecurimageUpstreamDefaultCharset = "abcdefghijkmnopqrstuvwxzyABCDEFGHJKLMNPQRSTUVWXZY0123456789"
	// FTTHDefaultCharset is the canonical lowercase form of the upstream
	// default under Securimage's default case-insensitive behavior.
	FTTHDefaultCharset = "abcdefghijkmnopqrstuvwxzy0123456789"

	defaultMaxImageBytes  int64 = 1 << 20 // 1 MiB; real challenges are far smaller.
	absoluteMaxImageBytes int64 = 16 << 20
	absoluteMaxPixels     int64 = 16 << 20
)

// CasePolicy defines how an answer is canonicalized before charset and length
// validation. It is required so case behavior is never inferred by a solver.
type CasePolicy string

const (
	CasePolicyExact      CasePolicy = "exact"
	CasePolicyASCIILower CasePolicy = "ascii-lower"
)

var (
	ErrInvalidProfile    = errors.New("captcha profile is invalid")
	ErrInvalidImage      = errors.New("captcha image is invalid")
	ErrInvalidAnswer     = errors.New("captcha answer is invalid")
	ErrSolverUnavailable = errors.New("captcha solver is unavailable")
	ErrCommandFailed     = errors.New("captcha command failed")
	ErrInvalidModel      = errors.New("captcha model is invalid")
	ErrInvalidContext    = errors.New("captcha context is nil")
)

// Profile describes a portal's expected CAPTCHA shape and answer alphabet.
// A Profile is a value so callers can safely customize, for example, an FTTH
// deployment that uses a non-default answer length.
type Profile struct {
	Name          string     `json:"name"`
	Width         int        `json:"width"`
	Height        int        `json:"height"`
	MinLength     int        `json:"min_length"`
	MaxLength     int        `json:"max_length"`
	Charset       string     `json:"charset"`
	CasePolicy    CasePolicy `json:"case_policy"`
	MinScore      float64    `json:"min_score"`
	MaxImageBytes int64      `json:"max_image_bytes"`
	MaxPixels     int64      `json:"max_pixels"`
}

// LegacyProfile returns the observed internet.tci.ir CAPTCHA contract:
// 306x64 pixels and five through seven Persian/Arabic decimal digits. Solver
// output is always normalized to ASCII digits.
func LegacyProfile() Profile {
	return Profile{
		Name:          LegacyProfileName,
		Width:         306,
		Height:        64,
		MinLength:     5,
		MaxLength:     7,
		Charset:       "0123456789",
		CasePolicy:    CasePolicyExact,
		MinScore:      0.85,
		MaxImageBytes: defaultMaxImageBytes,
		MaxPixels:     306 * 64,
	}
}

// FTTHProfile returns the observed 215x80, six-character image contract. Its
// charset is the canonical lowercase form of Securimage's upstream default,
// inferred for TCI until verified against human-labeled field challenges.
func FTTHProfile() Profile {
	return Profile{
		Name:          FTTHProfileName,
		Width:         215,
		Height:        80,
		MinLength:     6,
		MaxLength:     6,
		Charset:       FTTHDefaultCharset,
		CasePolicy:    CasePolicyASCIILower,
		MinScore:      0.85,
		MaxImageBytes: defaultMaxImageBytes,
		MaxPixels:     215 * 80,
	}
}

// Validate checks that a profile is internally consistent and safe to use.
func (p Profile) Validate() error {
	if strings.TrimSpace(p.Name) == "" || p.Width <= 0 || p.Height <= 0 ||
		p.MinLength <= 0 || p.MaxLength < p.MinLength || p.MaxLength > 128 ||
		p.MaxImageBytes <= 0 || p.MaxImageBytes > absoluteMaxImageBytes ||
		p.MaxPixels <= 0 || p.MaxPixels > absoluteMaxPixels || p.MinScore < 0 ||
		p.MinScore > 1 || math.IsNaN(p.MinScore) || math.IsInf(p.MinScore, 0) {
		return ErrInvalidProfile
	}
	pixels, ok := checkedPixels(p.Width, p.Height)
	if !ok || pixels > p.MaxPixels {
		return ErrInvalidProfile
	}
	if p.Charset == "" || utf8.RuneCountInString(p.Charset) > 256 || !utf8.ValidString(p.Charset) {
		return ErrInvalidProfile
	}
	if p.CasePolicy != CasePolicyExact && p.CasePolicy != CasePolicyASCIILower {
		return ErrInvalidProfile
	}
	if p.CasePolicy == CasePolicyASCIILower && asciiLower(p.Charset) != p.Charset {
		return ErrInvalidProfile
	}
	seen := make(map[rune]struct{})
	for _, r := range p.Charset {
		if r == utf8.RuneError || unicode.IsSpace(r) || unicode.IsControl(r) {
			return ErrInvalidProfile
		}
		if _, exists := seen[r]; exists {
			return ErrInvalidProfile
		}
		seen[r] = struct{}{}
	}
	return nil
}

// Challenge contains one untrusted image returned by a TCI portal. If Profile
// is zero, the profile is selected from Site. ProfileName can assert the
// expected profile when callers want an additional mismatch check.
type Challenge struct {
	Site        tci.Site
	Image       []byte
	ContentType string
	Profile     Profile
	ProfileName string
}

// Result is returned even for recognizable but rejected low-confidence
// guesses. Callers must only submit Text when Solve returns a nil error.
type Result struct {
	Text   string
	Score  float64
	Method string
}

// Solver converts one CAPTCHA image into a normalized answer.
type Solver interface {
	Solve(context.Context, Challenge) (Result, error)
}

// ValidateResult applies answer normalization, charset/length validation, and
// the profile confidence threshold to a result returned by any Solver. Portal
// clients that accept third-party Solver implementations can call this before
// submitting an answer.
func ValidateResult(result Result, profile Profile) (Result, error) {
	return acceptedResult(result, profile)
}

func resolveProfile(challenge Challenge) (Profile, error) {
	p := challenge.Profile
	if p.Name == "" {
		switch {
		case challenge.ProfileName == LegacyProfileName ||
			(challenge.ProfileName == "" && challenge.Site == tci.SiteInternet):
			p = LegacyProfile()
		case challenge.ProfileName == FTTHProfileName ||
			(challenge.ProfileName == "" && challenge.Site == tci.SiteFTTH):
			p = FTTHProfile()
		default:
			return Profile{}, ErrInvalidProfile
		}
	}
	if err := p.Validate(); err != nil {
		return Profile{}, err
	}
	if challenge.ProfileName != "" && challenge.ProfileName != p.Name {
		return Profile{}, ErrInvalidProfile
	}
	switch challenge.Site {
	case "", tci.SiteInternet, tci.SiteFTTH:
	default:
		return Profile{}, ErrInvalidProfile
	}
	if challenge.Site == tci.SiteInternet && p.Name != LegacyProfileName {
		return Profile{}, ErrInvalidProfile
	}
	if challenge.Site == tci.SiteFTTH && p.Name != FTTHProfileName {
		return Profile{}, ErrInvalidProfile
	}
	return p, nil
}

func checkedPixels(width, height int) (int64, bool) {
	if width <= 0 || height <= 0 {
		return 0, false
	}
	w, h := int64(width), int64(height)
	if w > math.MaxInt64/h {
		return 0, false
	}
	return w * h, true
}

func acceptedResult(result Result, profile Profile) (Result, error) {
	text, err := ValidateAnswer(result.Text, profile)
	result.Text = text
	if err != nil {
		return result, err
	}
	if result.Method == "" {
		return result, fmt.Errorf("%w: method is empty", ErrInvalidAnswer)
	}
	if math.IsNaN(result.Score) || math.IsInf(result.Score, 0) ||
		result.Score < 0 || result.Score > 1 {
		return result, fmt.Errorf("%w: score is outside [0,1]", ErrInvalidAnswer)
	}
	if result.Score < profile.MinScore {
		return result, fmt.Errorf("%w: score %.3f is below %.3f", tci.ErrLowConfidence, result.Score, profile.MinScore)
	}
	return result, nil
}
