package analyze

import (
	"bytes"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
)

// covers: ANL-02 gzip input gives the same findings and coverage as plain input
func TestANL02_GzipEqualsPlain(t *testing.T) {
	plain, err := os.ReadFile(testDataPath(t, "accesslog/access.log"))
	if err != nil {
		t.Fatal(err)
	}
	gz := writeTemp(t, "access.log.gz", gzipBytes(t, plain))
	a := run(t, "accesslog", testDataPath(t, "accesslog/access.log"), Options{})
	b := run(t, "accesslog", gz, Options{})
	if !reflect.DeepEqual(a.Findings, b.Findings) {
		t.Fatalf("findings differ between plain and gzip input")
	}
	if !reflect.DeepEqual(a.Coverage, b.Coverage) {
		t.Fatalf("coverage differs: %+v vs %+v", a.Coverage, b.Coverage)
	}
	if len(a.Findings) == 0 {
		t.Fatal("fixture produced no findings; the comparison proves nothing")
	}
}

// covers: ANL-02 ANL-23 a damaged gzip is an error, not a short file
func TestANL02_TruncatedGzipErrors(t *testing.T) {
	plain, err := os.ReadFile(testDataPath(t, "accesslog/access.log"))
	if err != nil {
		t.Fatal(err)
	}
	full := gzipBytes(t, bytes.Repeat(plain, 200))
	cut := writeTemp(t, "cut.log.gz", full[:len(full)-40])
	fn, err := Get("accesslog")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fn(cut, Options{}); err == nil {
		t.Fatal("truncated gzip returned no error")
	}
}

// covers: ANL-03 ANL-23 a 200 KB line in the middle does not stop the scan; later
// lines are still analysed and the cut line is counted as unparsed
func TestANL03_LongLineDoesNotStopScan(t *testing.T) {
	long := `192.0.2.10 - - [09/Dec/2026:10:01:30 +0000] "GET /long?q=` +
		strings.Repeat("a", 200<<10) + ` HTTP/1.1" 200 1 "-" "x"`
	content := strings.Join([]string{
		`192.0.2.10 - - [09/Dec/2026:10:01:00 +0000] "GET /upload/a.php HTTP/1.1" 200 88 "-" "x"`,
		long,
		`192.0.2.10 - - [09/Dec/2026:10:05:00 +0000] "GET /upload/a.php HTTP/1.1" 404 153 "-" "x"`,
	}, "\n") + "\n"
	path := writeTemp(t, "long.log", []byte(content))
	out := run(t, "accesslog", path, Options{})
	f := one(t, out, "web.status_flip")
	if lines(f) != "1-3" {
		t.Fatalf("flip lines = %q, want 1-3: the scan must continue past the long line", lines(f))
	}
	if out.Coverage.Lines != 3 || out.Coverage.UnparsedLines != 1 {
		t.Fatalf("coverage = %+v, want 3 lines and 1 unparsed", out.Coverage)
	}
}

// covers: ANL-03 unknown --encoding is a usage error
func TestANL03_UnknownEncodingIsUsage(t *testing.T) {
	fn, _ := Get("textlog")
	_, err := fn(testDataPath(t, "textlog/app.log"), Options{Contains: []string{"x"}, Encoding: "no-such-encoding"})
	mustErr(t, err, "encoding")
}

// covers: ANL-10 aggregation keyed by source address stops at MaxKeys and
// says that counts are lower bounds (MaxKeys rule)
func TestMaxKeys_SourceCapNoted(t *testing.T) {
	var b strings.Builder
	for i := 0; i < MaxKeys+10; i++ {
		fmt.Fprintf(&b, "2001:db8::%x - - [09/Dec/2026:10:00:00 +0000] \"GET /index.html HTTP/1.1\" 200 1\n", i+1)
	}
	out := run(t, "accesslog", writeTemp(t, "many.log", []byte(b.String())), Options{})
	if out.Coverage.Lines != int64(MaxKeys+10) {
		t.Fatalf("lines = %d", out.Coverage.Lines)
	}
	found := false
	for _, n := range out.Notes {
		if strings.Contains(n, "lower bounds") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no lower-bound note in %v", out.Notes)
	}
	if len(find(out, "web.top_sources")) != 1 {
		t.Fatal("top sources finding missing")
	}
}
