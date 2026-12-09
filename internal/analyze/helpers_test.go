package analyze

import (
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/c4bbage/irkit/internal/envelope"
	"github.com/c4bbage/irkit/internal/i18n"
)

var (
	linesRe    = regexp.MustCompile(`^\d+(-\d+)?$`)
	testUTCFix = time.FixedZone("+0800", 8*3600)
)

// testDataPath returns a file under testdata/.
func testDataPath(t *testing.T, rel string) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("testdata", rel))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// writeTemp writes content to a file in a fresh temporary directory.
func writeTemp(t *testing.T, name string, content []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func gzipBytes(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// run executes the named analyzer and checks the output invariants that
// every analyzer must hold (ENV-13, ENV-20, SAF-01, catalogue codes).
func run(t *testing.T, name, path string, opt Options) *Output {
	t.Helper()
	fn, err := Get(name)
	if err != nil {
		t.Fatal(err)
	}
	out, err := fn(path, opt)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	checkOutput(t, out)
	return out
}

func checkOutput(t *testing.T, out *Output) {
	t.Helper()
	if out.Coverage == nil {
		t.Fatal("coverage is nil (ENV-20)")
	}
	for _, f := range out.Findings {
		if !i18n.Has(f.Code) {
			t.Errorf("finding code %q is not in the catalogue", f.Code)
		}
		if f.Evidence == nil {
			// Only a zero-match textlog summary and an empty-report scan
			// carry no line reference.
			if !(f.Code == "textlog.matches" && f.Fields["count"] == int64(0)) && f.Code != "webshell.scan" {
				t.Errorf("finding %s has no evidence", f.Code)
			}
		} else if f.Evidence.Lines != "" && !linesRe.MatchString(f.Evidence.Lines) {
			t.Errorf("finding %s: evidence lines %q not in N or N-M form", f.Code, f.Evidence.Lines)
		}
		if f.Evidence != nil && f.Evidence.Ref != "" {
			t.Errorf("finding %s sets Evidence.Ref; the caller must fill it", f.Code)
		}
		for k, v := range f.Fields {
			if s, ok := v.(string); ok && !isSafeField(s) {
				t.Errorf("finding %s field %s = %q is not a safe value", f.Code, k, s)
			}
		}
	}
}

// isSafeField mirrors guard.SafeValue; a field outside the charset would be
// silently replaced by the envelope.
func isSafeField(s string) bool {
	if len(s) > 160 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune("._:@/+[]-", r):
		default:
			return false
		}
	}
	return true
}

// find returns the findings with the given code, in order.
func find(out *Output, code string) []envelope.Finding {
	var res []envelope.Finding
	for _, f := range out.Findings {
		if f.Code == code {
			res = append(res, f)
		}
	}
	return res
}

// one returns the single finding with the given code, failing otherwise.
func one(t *testing.T, out *Output, code string) envelope.Finding {
	t.Helper()
	fs := find(out, code)
	if len(fs) != 1 {
		t.Fatalf("want exactly one %s finding, got %d", code, len(fs))
	}
	return fs[0]
}

func lines(f envelope.Finding) string {
	if f.Evidence == nil {
		return ""
	}
	return f.Evidence.Lines
}

func mustErr(t *testing.T, err error, sub string) {
	t.Helper()
	if !errors.Is(err, ErrUsage) {
		t.Fatalf("want ErrUsage, got %v", err)
	}
	if sub != "" && !strings.Contains(err.Error(), sub) {
		t.Fatalf("error %q does not name %q", err, sub)
	}
}

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	tm, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatal(err)
	}
	return tm
}
