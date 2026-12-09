package analyze

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every script body below is an inert one-line snippet. None is executed or
// included by these tests; the scanner only reads bytes.
const (
	inertEval    = `<?php eval($_POST["x"]); ?>` + "\n"
	inertInclude = `<?php include($_GET["page"]); ?>` + "\n"
	inertWrite   = "<?php\nfile_put_contents(\"x.txt\", $_POST[\"d\"]);\n"
	inertPlain   = `<?php echo "hello"; ?>` + "\n"
)

// buildSite creates a directory tree with one of each case. It returns the
// root of the tree and the directory holding an outside file.
func buildSite(t *testing.T) (root, outside string) {
	t.Helper()
	base := t.TempDir()
	root = filepath.Join(base, "site")
	outside = filepath.Join(base, "outside")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	put := func(rel, body string) {
		p := filepath.Join(root, rel)
		must(os.MkdirAll(filepath.Dir(p), 0o755))
		must(os.WriteFile(p, []byte(body), 0o600))
	}
	put("index.php", inertPlain)
	put("shell.php", inertEval)
	put("inc/inc.php", inertInclude)
	put("up.php", inertWrite)
	put("notes.txt", "eval($_POST) mentioned in prose\n")
	put("vendor/lib/evil.php", inertEval)
	put(".git/HEAD", "ref: refs/heads/main\n")
	put(".git/hooks/x.php", inertEval)
	// Larger than 2 MiB: counted as oversize, never read.
	must(os.WriteFile(filepath.Join(root, "big.php"), bytes.Repeat([]byte("a"), 2<<20+1), 0o600))
	must(os.MkdirAll(outside, 0o755))
	must(os.WriteFile(filepath.Join(outside, "secret.php"), []byte(inertEval), 0o600))
	must(os.Symlink(filepath.Join(outside, "secret.php"), filepath.Join(root, "link.php")))
	return root, outside
}

// covers: ANL-12 round 1 and round 2 on a directory, with exact report
// lines, dependency-directory separation and the scan totals
func TestANL12_WebshellScanDirectory(t *testing.T) {
	root, _ := buildSite(t)
	out := run(t, "webshell", root, Options{})

	wantReport := strings.Join([]string{
		"inc/inc.php:1: " + strings.TrimSpace(inertInclude),
		"shell.php:1: " + strings.TrimSpace(inertEval),
		"up.php:0: write=file_put_contents input=$_POST",
		"vendor/lib/evil.php:1: " + strings.TrimSpace(inertEval),
		"",
	}, "\n")
	if string(out.Report) != wantReport {
		t.Fatalf("report =\n%s\nwant\n%s", out.Report, wantReport)
	}

	inc := one(t, out, "webshell.include_input")
	if inc.Severity != "high" || lines(inc) != "1" || inc.UntrustedText != "inc/inc.php" {
		t.Fatalf("include finding = %+v", inc)
	}
	if fs := find(out, "webshell.exec_input"); len(fs) != 2 {
		t.Fatalf("want 2 exec findings (one in vendor), got %d", len(fs))
	} else {
		if lines(fs[0]) != "2" || fs[0].Fields["in_dependency_dir"] != false {
			t.Fatalf("first exec = %+v", fs[0])
		}
		if lines(fs[1]) != "4" || fs[1].Fields["in_dependency_dir"] != true {
			t.Fatalf("second exec = %+v", fs[1])
		}
	}
	w := one(t, out, "webshell.write_input")
	if w.Severity != "medium" || lines(w) != "3" {
		t.Fatalf("write finding = %+v", w)
	}

	scan := one(t, out, "webshell.scan")
	want := map[string]any{
		"files_scanned":              int64(4),
		"files_matched":              int64(3),
		"files_in_dependency_dirs":   int64(1),
		"matches":                    int64(3),
		"matches_in_dependency_dirs": int64(1),
		"vcs_files_skipped":          int64(2),
		"symlinks_skipped":           int64(1),
		"oversize_skipped":           int64(1),
		"unsafe_archive_entries":     int64(0),
	}
	for k, v := range want {
		if scan.Fields[k] != v {
			t.Errorf("scan %s = %v, want %v", k, scan.Fields[k], v)
		}
	}
	if out.Coverage.SourceTZ != "UTC" || out.Coverage.Lines != 5 {
		t.Fatalf("coverage = %+v", out.Coverage)
	}
}

// covers: ANL-22 the scanner never follows a symlink, so a file outside the
// directory is not read and does not appear in the report
func TestANL22_SymlinkNotFollowed(t *testing.T) {
	root, _ := buildSite(t)
	out := run(t, "webshell", root, Options{})
	if strings.Contains(string(out.Report), "link.php") || strings.Contains(string(out.Report), "secret") {
		t.Fatalf("symlink target was read:\n%s", out.Report)
	}
	scan := one(t, out, "webshell.scan")
	if scan.Fields["symlinks_skipped"] != int64(1) {
		t.Fatalf("symlinks_skipped = %v", scan.Fields["symlinks_skipped"])
	}
}

// archiveSpec is one entry for the archive tests.
type archiveSpec struct{ name, body string }

var traversalEntries = []archiveSpec{
	{"ok/page.php", inertInclude},
	{"../evil.php", inertEval},
	{"/abs/evil.php", inertEval},
}

func writeTarFile(t *testing.T, name string, gz bool, entries []archiveSpec) string {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		if err := tw.WriteHeader(&tar.Header{Name: e.name, Mode: 0o600, Size: int64(len(e.body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	data := buf.Bytes()
	if gz {
		data = gzipBytes(t, data)
	}
	return writeTemp(t, name, data)
}

// covers: ANL-22 archive entries with absolute names or ".." components are
// counted and never processed, for tar, tgz and zip
func TestANL22_ArchiveTraversalEntryRejected(t *testing.T) {
	for _, tc := range []struct {
		name string
		path func(t *testing.T) string
	}{
		{"tar", func(t *testing.T) string { return writeTarFile(t, "site.tar", false, traversalEntries) }},
		{"tgz", func(t *testing.T) string { return writeTarFile(t, "site.tgz", true, traversalEntries) }},
		{"zip", func(t *testing.T) string {
			var buf bytes.Buffer
			zw := zip.NewWriter(&buf)
			for _, e := range traversalEntries {
				w, err := zw.Create(e.name)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := w.Write([]byte(e.body)); err != nil {
					t.Fatal(err)
				}
			}
			if err := zw.Close(); err != nil {
				t.Fatal(err)
			}
			return writeTemp(t, "site.zip", buf.Bytes())
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := run(t, "webshell", tc.path(t), Options{})
			scan := one(t, out, "webshell.scan")
			if scan.Fields["unsafe_archive_entries"] != int64(2) {
				t.Fatalf("unsafe_archive_entries = %v, want 2", scan.Fields["unsafe_archive_entries"])
			}
			inc := one(t, out, "webshell.include_input")
			if inc.UntrustedText != "ok/page.php" || lines(inc) != "1" {
				t.Fatalf("include finding = %+v", inc)
			}
			if find(out, "webshell.exec_input") != nil {
				t.Fatal("the traversal entry must not be processed")
			}
			if strings.Contains(string(out.Report), "evil") {
				t.Fatalf("rejected entry reached the report:\n%s", out.Report)
			}
		})
	}
}

// covers: ANL-12 a non-script suffix inside an archive is ignored, and the
// scan rejects a non-archive, non-directory input
func TestANL12_ArchiveSuffixAndInputKind(t *testing.T) {
	path := writeTarFile(t, "mixed.tar", false, []archiveSpec{{"a.txt", "eval($_POST)"}, {"b.php", inertPlain}})
	out := run(t, "webshell", path, Options{})
	if s := one(t, out, "webshell.scan"); s.Fields["files_scanned"] != int64(1) {
		t.Fatalf("files_scanned = %v, want 1", s.Fields["files_scanned"])
	}
	fn, _ := Get("webshell")
	_, err := fn(writeTemp(t, "plain.txt", []byte("x")), Options{})
	mustErr(t, err, "")
}
