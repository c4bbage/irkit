package guard

import "regexp"

type redactRule struct {
	re   *regexp.Regexp
	repl string
}

// Order matters: block-like and prefixed forms first, generic key=value last.
var redactRules = []redactRule{
	{regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`), "[REDACTED:private_key]"},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}`), "[REDACTED:jwt]"},
	{regexp.MustCompile(`\b(glpat-|ghp_|gho_|ghs_|github_pat_|xox[abprs]-|sk-)[A-Za-z0-9_-]{12,}`), "[REDACTED:token]"},
	{regexp.MustCompile(`\b(AKIA|ASIA|LTAI)[A-Za-z0-9]{12,}`), "[REDACTED:access_key]"},
	{regexp.MustCompile(`(?i)\b(authorization\s*:\s*)(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`), "${1}[REDACTED:authorization]"},
	{regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^\s/:@]+:)[^\s/@]+@`), "${1}[REDACTED:url_password]@"},
	{regexp.MustCompile(`(?i)((?:[a-z0-9_.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential)[a-z0-9_.-]*)["']?\s*[=:]\s*["']?)[^\s"'&;,]{3,}`), "${1}[REDACTED:secret]"},
	{regexp.MustCompile(`(\b(?:mysql|mysqldump|mysqladmin)\b[^|;\n]*?\s-p)[^\s-]\S{2,}`), "${1}[REDACTED:secret]"},
	{regexp.MustCompile(`(\b(?:sshpass\s+-p|redis-cli\b[^|;\n]*?\s-a)\s+)\S+`), "${1}[REDACTED:secret]"},
}

// Redact masks credential-shaped content (SAF-10). The original stays in
// the evidence file; only output is masked.
func Redact(s string) string {
	for _, r := range redactRules {
		s = r.re.ReplaceAllString(s, r.repl)
	}
	return s
}
