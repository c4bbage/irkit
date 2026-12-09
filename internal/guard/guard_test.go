package guard

import (
	"strings"
	"testing"
	"unicode"
)

// covers: SAF-02
func TestSAF02_StripControl(t *testing.T) {
	in := "a\x1b[31mred\x1b[0m\x07b\x00c‮d\x1b]0;title\x07e\tf\r\n\x9bg\xff"
	out := StripControl(in)
	for _, r := range out {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			t.Fatalf("control or format rune %U survived in %q", r, out)
		}
	}
	if !strings.Contains(out, "ared") || strings.Contains(out, "title") || strings.Contains(out, "[31m") {
		t.Errorf("unexpected result %q", out)
	}
}

// covers: SAF-03
func TestSAF03_UntrustedIsCappedAndIdempotent(t *testing.T) {
	long := strings.Repeat("漢", 500)
	out := Untrusted(long)
	if n := len([]rune(out)); n > MaxUntrusted+len([]rune(truncMark)) {
		t.Fatalf("got %d runes", n)
	}
	if !strings.HasSuffix(out, truncMark) {
		t.Error("truncation is not marked")
	}
	if Untrusted(out) != out {
		t.Error("not idempotent")
	}
	if Untrusted("short") != "short" {
		t.Error("short text changed")
	}
}

// covers: SAF-10
func TestSAF10_Redact(t *testing.T) {
	cases := map[string]string{
		"DB_PASSWORD=hunter2secret":                                              "hunter2secret",
		`"api_key": "abcd1234efgh5678"`:                                          "abcd1234efgh5678",
		"mysql -uroot -pS3cretPass db":                                           "S3cretPass",
		"curl https://user:p4ssw0rd@example.com/x":                               "p4ssw0rd",
		"Authorization: Bearer abcdefghijklmnop.qrstuv":                          "abcdefghijklmnop",
		"token glpat-AbCdEfGhIjKlMnOpQrSt here":                                  "AbCdEfGhIjKlMnOpQrSt",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----": "MIIEow",
		"sshpass -p Passw0rd! ssh host":                                          "Passw0rd!",
		"key AKIAABCDEFGHIJKLMNOP":                                               "ABCDEFGHIJKLMNOP",
		"jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.abcdefgh":               "eyJzdWIiOiIxMjM0NTYifQ",
		"secret_token: 'zzzzyyyyxxxx'":                                           "zzzzyyyyxxxx",
	}
	for in, secret := range cases {
		out := Redact(in)
		if strings.Contains(out, secret) {
			t.Errorf("secret survived: %q -> %q", in, out)
		}
		if !strings.Contains(out, "[REDACTED:") {
			t.Errorf("no redaction marker: %q -> %q", in, out)
		}
	}
	for _, keep := range []string{"find / -perm -4000 -print", "ss -lntup", "/usr/bin/passwd", "sshd: root@pts/0"} {
		if Redact(keep) != keep {
			t.Errorf("over-redacted %q -> %q", keep, Redact(keep))
		}
	}
}

func TestSafeValue(t *testing.T) {
	for _, ok := range []string{"", "root", "192.0.2.10", "2001:db8::1", "e:20261209T031500Z-a1b2/raw.out", "120-126"} {
		if !SafeValue(ok) {
			t.Errorf("rejected %q", ok)
		}
	}
	for _, bad := range []string{"a b", "x;y", "$(id)", "a\nb", "`id`", "a|b", "run 'this'", strings.Repeat("a", 200)} {
		if SafeValue(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}
