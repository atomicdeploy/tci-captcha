package captcha

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// NormalizeDigits maps Persian and Arabic-Indic decimal digits to ASCII. All
// other runes are preserved.
func NormalizeDigits(value string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= '\u06f0' && r <= '\u06f9':
			return '0' + (r - '\u06f0')
		case r >= '\u0660' && r <= '\u0669':
			return '0' + (r - '\u0660')
		default:
			return r
		}
	}, value)
}

// ValidateAnswer normalizes digits and enforces a profile's rune length and
// exact character set. Leading and trailing Unicode whitespace is ignored;
// line breaks are always rejected.
func ValidateAnswer(value string, profile Profile) (string, error) {
	if err := profile.Validate(); err != nil {
		return "", err
	}
	if !utf8.ValidString(value) || containsLineBreak(value) {
		return "", ErrInvalidAnswer
	}
	value = NormalizeDigits(strings.TrimSpace(value))
	if profile.CasePolicy == CasePolicyASCIILower {
		value = asciiLower(value)
	}
	length := utf8.RuneCountInString(value)
	if length < profile.MinLength || length > profile.MaxLength {
		return value, fmt.Errorf("%w: answer length is outside profile bounds", ErrInvalidAnswer)
	}
	allowed := make(map[rune]struct{}, utf8.RuneCountInString(profile.Charset))
	for _, r := range profile.Charset {
		allowed[r] = struct{}{}
	}
	for _, r := range value {
		if _, ok := allowed[r]; !ok {
			return value, fmt.Errorf("%w: answer contains a character outside the profile charset", ErrInvalidAnswer)
		}
	}
	return value, nil
}

func asciiLower(value string) string {
	return strings.Map(func(character rune) rune {
		if character >= 'A' && character <= 'Z' {
			return character + ('a' - 'A')
		}
		return character
	}, value)
}

func containsLineBreak(value string) bool {
	for _, character := range value {
		switch character {
		case '\n', '\v', '\f', '\r', '\u0085':
			return true
		}
		if unicode.Is(unicode.Zl, character) || unicode.Is(unicode.Zp, character) {
			return true
		}
	}
	return false
}

func parseOneLineOutput(output []byte, profile Profile) (string, error) {
	if len(output) == 0 {
		return "", ErrInvalidAnswer
	}
	value := string(output)
	if strings.HasSuffix(value, "\n") {
		value = strings.TrimSuffix(value, "\n")
		value = strings.TrimSuffix(value, "\r")
	}
	if strings.ContainsAny(value, "\r\n") {
		return "", fmt.Errorf("%w: command output is not one line", ErrInvalidAnswer)
	}
	return ValidateAnswer(value, profile)
}
