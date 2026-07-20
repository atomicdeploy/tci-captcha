package captcha

import (
	"errors"
	"testing"

	tci "github.com/atomicdeploy/tci-captcha"
)

func TestBuiltInProfiles(t *testing.T) {
	legacy := LegacyProfile()
	if err := legacy.Validate(); err != nil {
		t.Fatalf("LegacyProfile.Validate() = %v", err)
	}
	if legacy.Width != 306 || legacy.Height != 64 || legacy.MinLength != 5 || legacy.MaxLength != 7 || legacy.Charset != "0123456789" {
		t.Fatalf("unexpected legacy profile: %+v", legacy)
	}
	ftth := FTTHProfile()
	if err := ftth.Validate(); err != nil {
		t.Fatalf("FTTHProfile.Validate() = %v", err)
	}
	if ftth.Width != 215 || ftth.Height != 80 || ftth.MinLength != 6 || ftth.MaxLength != 6 ||
		ftth.Charset != FTTHDefaultCharset || ftth.CasePolicy != CasePolicyASCIILower {
		t.Fatalf("unexpected FTTH profile: %+v", ftth)
	}
	ftth.MinLength, ftth.MaxLength, ftth.Charset = 4, 8, "ABCDEFGH"
	ftth.CasePolicy = CasePolicyExact
	if err := ftth.Validate(); err != nil {
		t.Fatalf("customized FTTH profile should remain valid: %v", err)
	}
}

func TestProfileValidationRejectsUnsafeValues(t *testing.T) {
	tests := []Profile{
		{},
		{Name: "x", Width: 2, Height: 2, MinLength: 2, MaxLength: 1, Charset: "01", MinScore: .5, MaxImageBytes: 100, MaxPixels: 4},
		{Name: "x", Width: 2, Height: 2, MinLength: 1, MaxLength: 1, Charset: "00", MinScore: .5, MaxImageBytes: 100, MaxPixels: 4},
		{Name: "x", Width: 2, Height: 2, MinLength: 1, MaxLength: 1, Charset: "0", MinScore: 1.1, MaxImageBytes: 100, MaxPixels: 4},
		{Name: "x", Width: 3, Height: 2, MinLength: 1, MaxLength: 1, Charset: "0", MinScore: .5, MaxImageBytes: 100, MaxPixels: 5},
	}
	for index, profile := range tests {
		if !errors.Is(profile.Validate(), ErrInvalidProfile) {
			t.Errorf("case %d was accepted", index)
		}
	}
}

func TestResolveProfileFromSiteAndRejectMismatch(t *testing.T) {
	profile, err := resolveProfile(Challenge{Site: tci.SiteInternet})
	if err != nil || profile.Name != LegacyProfileName {
		t.Fatalf("resolveProfile(internet) = %+v, %v", profile, err)
	}
	_, err = resolveProfile(Challenge{Site: tci.SiteInternet, Profile: FTTHProfile()})
	if !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("mismatch error = %v", err)
	}
}

func TestNormalizeAndValidateAnswer(t *testing.T) {
	if got := NormalizeDigits("a۱۲٣٤۵b"); got != "a12345b" {
		t.Fatalf("NormalizeDigits() = %q", got)
	}
	profile := testProfile(2, 2, 5, 5, "0123456789")
	answer, err := ValidateAnswer(" ۱۲٣٤۵ ", profile)
	if err != nil || answer != "12345" {
		t.Fatalf("ValidateAnswer() = %q, %v", answer, err)
	}
	for _, invalid := range []string{
		"1234", "123456", "12x45", "12\n345", "12345\v", "\f12345", "12345\u0085",
		"\u202812345", "12345\u2029", string([]byte{0xff}),
	} {
		if _, err := ValidateAnswer(invalid, profile); !errors.Is(err, ErrInvalidAnswer) {
			t.Errorf("ValidateAnswer(%q) error = %v", invalid, err)
		}
	}
}

func TestCasePolicyCanonicalizesBeforeCharsetValidation(t *testing.T) {
	profile := FTTHProfile()
	answer, err := ValidateAnswer(" AbC123 ", profile)
	if err != nil || answer != "abc123" {
		t.Fatalf("case-insensitive ValidateAnswer() = %q, %v", answer, err)
	}
	profile.CasePolicy = CasePolicyExact
	if _, err := ValidateAnswer("AbC123", profile); !errors.Is(err, ErrInvalidAnswer) {
		t.Fatalf("case-sensitive error = %v", err)
	}
	profile.CasePolicy = "unknown"
	if !errors.Is(profile.Validate(), ErrInvalidProfile) {
		t.Fatal("unknown case policy was accepted")
	}
}

func TestAcceptedResultLowConfidence(t *testing.T) {
	profile := testProfile(2, 2, 1, 1, "0")
	profile.MinScore = .8
	result, err := acceptedResult(Result{Text: "0", Score: .79, Method: "test"}, profile)
	if result.Text != "0" || !errors.Is(err, tci.ErrLowConfidence) {
		t.Fatalf("acceptedResult() = %+v, %v", result, err)
	}
}

func testProfile(width, height, minLength, maxLength int, charset string) Profile {
	return Profile{
		Name:          "test",
		Width:         width,
		Height:        height,
		MinLength:     minLength,
		MaxLength:     maxLength,
		Charset:       charset,
		CasePolicy:    CasePolicyExact,
		MinScore:      .75,
		MaxImageBytes: 1 << 16,
		MaxPixels:     int64(width * height),
	}
}
