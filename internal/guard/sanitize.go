// Package guard holds the safety rules of docs/contracts/safety.md:
// untrusted-text handling, credential redaction and the probe read-only lint.
package guard

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxUntrusted is the rune cap for one piece of untrusted text (SAF-03).
const MaxUntrusted = 200

const truncMark = "…[truncated]"

var ansiRe = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)?|\x1b[@-Z\\-_]`)

// StripControl removes terminal escape sequences and control characters
// (SAF-02). Tabs become spaces; invalid UTF-8 becomes U+FFFD.
func StripControl(s string) string {
	s = ansiRe.ReplaceAllString(s, "")
	var b strings.Builder
	b.Grow(len(s))
	for len(s) > 0 {
		r, n := utf8.DecodeRuneInString(s)
		s = s[n:]
		switch {
		case r == '\t':
			b.WriteByte(' ')
		case r == utf8.RuneError && n == 1:
			b.WriteRune('�')
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), r == ' ', r == ' ':
			// dropped: C0/C1 controls, bidi and other format characters
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Untrusted prepares text that came from a target or from evidence for
// output: control characters removed, credentials redacted, length capped.
// It is idempotent.
func Untrusted(s string) string {
	s = Redact(StripControl(s))
	if utf8.RuneCountInString(s) <= MaxUntrusted {
		return s
	}
	if strings.HasSuffix(s, truncMark) && utf8.RuneCountInString(s) <= MaxUntrusted+utf8.RuneCountInString(truncMark) {
		return s
	}
	r := []rune(s)
	return string(r[:MaxUntrusted]) + truncMark
}

var safeValueRe = regexp.MustCompile(`^[A-Za-z0-9._:@/+\[\]-]{0,160}$`)

// SafeValue reports whether a string may appear in a trusted slot
// (fields, next commands, names): a restricted charset with no spaces.
func SafeValue(s string) bool { return safeValueRe.MatchString(s) }

var nameRe = regexp.MustCompile(`^[a-z0-9_]{1,48}$`)

// SafeName reports whether s is a valid section or probe name (PRB-02).
func SafeName(s string) bool { return nameRe.MatchString(s) }
