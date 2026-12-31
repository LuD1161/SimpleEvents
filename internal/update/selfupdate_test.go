package update

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeRelease is a release server for tests: the GitHub API answer, an archive per platform and checksums.txt.
type fakeRelease struct {
	srv      *httptest.Server
	tag      string
	assets   []string          // asset names the API lists
	files    map[string][]byte // path under /download/<tag>/ -> body
	mu       sync.Mutex
	requests []string
}

func (f *fakeRelease) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.requests)
}

const newBinary = "#!/bin/sh\necho new\n"

func tarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	for _, name := range []string{"LICENSE", "simple-events", "README.md"} {
		body, ok := files[name]
		if !ok {
			continue
		}
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func zipOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for _, name := range []string{"LICENSE", "simple-events.exe"} {
		body, ok := files[name]
		if !ok {
			continue
		}
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// newFakeRelease serves release tag with archives for linux/amd64 and windows/amd64 and a matching checksums.txt.
func newFakeRelease(t *testing.T, tag string) *fakeRelease {
	t.Helper()
	ver := strings.TrimPrefix(tag, "v")
	f := &fakeRelease{tag: tag, files: map[string][]byte{}}
	lin := ArchiveName(ver, "linux", "amd64")
	win := ArchiveName(ver, "windows", "amd64")
	f.files[lin] = tarGz(t, map[string]string{"LICENSE": "license", "simple-events": newBinary})
	f.files[win] = zipOf(t, map[string]string{"LICENSE": "license", "simple-events.exe": newBinary})
	var sums strings.Builder
	for _, n := range []string{lin, win} {
		fmt.Fprintf(&sums, "%x  %s\n", sha256.Sum256(f.files[n]), n)
	}
	f.files["checksums.txt"] = []byte(sums.String())
	f.assets = []string{lin, win, "checksums.txt"}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.requests = append(f.requests, r.URL.Path+" "+r.UserAgent())
		f.mu.Unlock()
		switch {
		case r.URL.Path == "/api/latest":
			type asset struct {
				Name string `json:"name"`
			}
			var as []asset
			for _, a := range f.assets {
				as = append(as, asset{a})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"tag_name": f.tag, "draft": false, "prerelease": false, "assets": as})
		case strings.HasPrefix(r.URL.Path, "/download/"+f.tag+"/"):
			body, ok := f.files[strings.TrimPrefix(r.URL.Path, "/download/"+f.tag+"/")]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(body)
		case r.URL.Path == "/redirect-away":
			http.Redirect(w, r, "https://example.com/x", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// exeCopy is a stand-in for the running executable in a temp folder; the test binary itself is never touched.
func exeCopy(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "simple-events")
	if err := os.WriteFile(p, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func (f *fakeRelease) opts(exe string) SelfOptions {
	return SelfOptions{Current: "0.1.0", Release: true, GOOS: "linux", GOARCH: "amd64", Exe: exe,
		APIURL: f.srv.URL + "/api/latest", DownloadBase: f.srv.URL + "/download", Client: f.srv.Client(), Timeout: 10 * time.Second}
}

func TestSelfUpdateReplaces(t *testing.T) {
	f := newFakeRelease(t, "v0.2.0")
	exe := exeCopy(t)
	link := filepath.Join(t.TempDir(), "se-link")
	if err := os.Symlink(exe, link); err != nil {
		t.Fatal(err)
	}
	r, err := SelfUpdate(context.Background(), f.opts(link))
	if err != nil {
		t.Fatal(err)
	}
	// SelfUpdate resolves the link, and every symlink on the way: on macOS the temp dir is under /var, a link to
	// /private/var. Compare the resolved paths so the check holds wherever the temp dir lives.
	want, err := filepath.EvalSymlinks(exe)
	if err != nil {
		t.Fatal(err)
	}
	got, err := filepath.EvalSymlinks(r.Path)
	if err != nil {
		t.Fatalf("%+v: %v", r, err)
	}
	if !r.Updated || !r.Newer || r.Current != "0.1.0" || r.Latest != "0.2.0" || got != want || r.Leftover != "" {
		t.Fatalf("%+v (resolved path %q, want %q)", r, got, want)
	}
	if b, _ := os.ReadFile(exe); string(b) != newBinary {
		t.Fatalf("executable not replaced: %q", b)
	}
	if st, _ := os.Lstat(link); st.Mode()&os.ModeSymlink == 0 {
		t.Fatal("the symlink itself was replaced; the target should be")
	}
	if st, _ := os.Stat(exe); st.Mode().Perm()&0o111 == 0 {
		t.Fatalf("not executable: %v", st.Mode())
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(exe), ".simple-events-update-*")); len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
	if len(f.seen()) != 3 || !strings.Contains(f.seen()[0], "simple-events/0.1.0 (linux/amd64)") {
		t.Fatalf("requests: %v", f.seen())
	}
}

func TestSelfUpdateWindowsMovesAside(t *testing.T) {
	f := newFakeRelease(t, "v0.2.0")
	exe := exeCopy(t)
	o := f.opts(exe)
	o.GOOS = "windows"
	if err := os.WriteFile(exe+".old", []byte("leftover"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := SelfUpdate(context.Background(), o)
	if err != nil || !r.Updated {
		t.Fatalf("%+v %v", r, err)
	}
	if b, _ := os.ReadFile(exe); string(b) != newBinary {
		t.Fatalf("not replaced: %q", b)
	}
	if _, err := os.Stat(exe + ".old"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the moved-aside executable should be removed when the system allows it")
	}
}

func TestReplaceExeWindowsFailures(t *testing.T) {
	dir := t.TempDir()
	if _, err := replaceExe(filepath.Join(dir, "tmp"), filepath.Join(dir, "missing"), "windows"); err == nil || !strings.Contains(err.Error(), "by hand") {
		t.Fatalf("%v", err)
	}
	exe := filepath.Join(dir, "se")
	if err := os.WriteFile(exe, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := replaceExe(filepath.Join(dir, "missing-tmp"), exe, "windows"); err == nil {
		t.Fatal("want an error")
	}
	if b, _ := os.ReadFile(exe); string(b) != "old" {
		t.Fatal("the old executable was not moved back")
	}
	if _, err := replaceExe(filepath.Join(dir, "missing-tmp"), exe, "linux"); err == nil {
		t.Fatal("want an error")
	}
}

func TestSelfUpdateUpToDate(t *testing.T) {
	f := newFakeRelease(t, "v0.2.0")
	exe := exeCopy(t)
	for _, cur := range []string{"0.2.0", "v0.3.0"} {
		o := f.opts(exe)
		o.Current = cur
		r, err := SelfUpdate(context.Background(), o)
		if err != nil || r.Newer || r.Updated {
			t.Fatalf("%s: %+v %v", cur, r, err)
		}
	}
	if b, _ := os.ReadFile(exe); string(b) != "old" {
		t.Fatal("changed")
	}
	if len(f.seen()) != 2 {
		t.Fatalf("only the API should be asked: %v", f.seen())
	}
}

func TestSelfUpdateCheckOnly(t *testing.T) {
	f := newFakeRelease(t, "v0.2.0")
	exe := exeCopy(t)
	o := f.opts(exe)
	o.CheckOnly, o.Release = true, false // --check works for any build whose version parses
	r, err := SelfUpdate(context.Background(), o)
	if err != nil || !r.Newer || r.Updated || r.Latest != "0.2.0" {
		t.Fatalf("%+v %v", r, err)
	}
	if b, _ := os.ReadFile(exe); string(b) != "old" {
		t.Fatal("changed")
	}
}

func TestSelfUpdateChecksumMismatch(t *testing.T) {
	f := newFakeRelease(t, "v0.2.0")
	name := ArchiveName("0.2.0", "linux", "amd64")
	f.files[name] = append(bytes.Clone(f.files[name]), 0)
	exe := exeCopy(t)
	_, err := SelfUpdate(context.Background(), f.opts(exe))
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("%v", err)
	}
	if b, _ := os.ReadFile(exe); string(b) != "old" {
		t.Fatal("changed despite the mismatch")
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(exe), ".simple-events-update-*")); len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
}

func TestSelfUpdateChecksumsProblems(t *testing.T) {
	for name, sums := range map[string]string{
		"not listed in checksums.txt": "abc  other.tar.gz\n",
		"is not a SHA-256":            "zz  " + ArchiveName("0.2.0", "linux", "amd64") + "\n",
	} {
		f := newFakeRelease(t, "v0.2.0")
		f.files["checksums.txt"] = []byte(sums)
		if _, err := SelfUpdate(context.Background(), f.opts(exeCopy(t))); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
	f := newFakeRelease(t, "v0.2.0")
	delete(f.files, "checksums.txt")
	if _, err := SelfUpdate(context.Background(), f.opts(exeCopy(t))); err == nil || !strings.Contains(err.Error(), "download checksums.txt") {
		t.Fatalf("%v", err)
	}
}

func TestSelfUpdateMissingPlatform(t *testing.T) {
	f := newFakeRelease(t, "v0.2.0")
	o := f.opts(exeCopy(t))
	o.GOARCH = "riscv64"
	_, err := SelfUpdate(context.Background(), o)
	if err == nil || !strings.Contains(err.Error(), "has no simple-events_0.2.0_linux_riscv64.tar.gz for linux/riscv64") {
		t.Fatalf("%v", err)
	}
	// Listed by the API but not downloadable.
	f = newFakeRelease(t, "v0.2.0")
	delete(f.files, ArchiveName("0.2.0", "linux", "amd64"))
	if _, err := SelfUpdate(context.Background(), f.opts(exeCopy(t))); err == nil || !strings.Contains(err.Error(), "HTTP status 404") {
		t.Fatalf("%v", err)
	}
}

func TestSelfUpdateNotRelease(t *testing.T) {
	f := newFakeRelease(t, "v0.2.0")
	o := f.opts(exeCopy(t))
	o.Release = false
	if _, err := SelfUpdate(context.Background(), o); !errors.Is(err, ErrNotRelease) {
		t.Fatalf("%v", err)
	}
	o.Release, o.Current = true, "dev"
	if _, err := SelfUpdate(context.Background(), o); !errors.Is(err, ErrNotRelease) {
		t.Fatalf("%v", err)
	}
	if len(f.seen()) != 0 {
		t.Fatalf("requests sent: %v", f.seen())
	}
}

func TestSelfUpdateUnwritable(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a folder the user cannot write")
	}
	f := newFakeRelease(t, "v0.2.0")
	exe := exeCopy(t)
	dir := filepath.Dir(exe)
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	_, err := SelfUpdate(context.Background(), f.opts(exe))
	if !errors.Is(err, ErrNotWritable) || !strings.Contains(err.Error(), dir) {
		t.Fatalf("%v", err)
	}
	if len(f.seen()) != 1 {
		t.Fatalf("nothing should be downloaded: %v", f.seen())
	}
}

func TestSelfUpdateBadAnswers(t *testing.T) {
	for _, c := range []struct {
		tag, want string
	}{
		{"0.2.0", "not a version"},
		{"vnope", "not a version"},
		{"v0.2.0\x1b[31m", "not a version"},
	} {
		f := newFakeRelease(t, c.tag)
		if _, err := SelfUpdate(context.Background(), f.opts(exeCopy(t))); err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "\x1b") {
			t.Errorf("%q: %v", c.tag, err)
		}
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/draft":
			_, _ = w.Write([]byte(`{"tag_name":"v9.0.0","prerelease":true}`))
		case "/junk":
			_, _ = w.Write([]byte(`{`))
		case "/big":
			_, _ = w.Write(bytes.Repeat([]byte(" "), maxReleaseJSON+1))
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()
	for path, want := range map[string]string{"/draft": "draft or prerelease", "/junk": "latest release", "/big": "larger than", "/err": "status 500"} {
		o := SelfOptions{Current: "0.1.0", Release: true, GOOS: "linux", GOARCH: "amd64", APIURL: srv.URL + path,
			DownloadBase: srv.URL + "/download", Client: srv.Client()}
		if _, err := SelfUpdate(context.Background(), o); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", path, err)
		}
	}
}

// Only https URLs on the release hosts are fetched, and redirects elsewhere are refused.
func TestSelfUpdateURLPolicy(t *testing.T) {
	f := newFakeRelease(t, "v0.2.0")
	o := f.opts(exeCopy(t))
	o.APIURL = strings.Replace(o.APIURL, "https://", "http://", 1)
	if _, err := SelfUpdate(context.Background(), o); err == nil || !strings.Contains(err.Error(), "not an https URL") {
		t.Fatalf("%v", err)
	}
	o = f.opts(exeCopy(t))
	o.APIURL = f.srv.URL + "/redirect-away"
	if _, err := SelfUpdate(context.Background(), o); err == nil || !strings.Contains(err.Error(), "not an official release host") {
		t.Fatalf("%v", err)
	}
	g, err := newGetter(SelfOptions{APIURL: ReleaseAPI, DownloadBase: DownloadBase})
	if err != nil {
		t.Fatal(err)
	}
	for u, ok := range map[string]bool{
		"https://api.github.com/x": true, "https://github.com/x": true, "https://objects.githubusercontent.com/x": true,
		"https://release-assets.githubusercontent.com/x": true, "http://github.com/x": false, "https://evil.example.com/x": false,
	} {
		if _, err := g.get(context.Background(), u, 1); ok == (err != nil && strings.Contains(err.Error(), "refusing")) {
			t.Errorf("%s: %v", u, err)
		}
	}
}

func TestSelfUpdateTimeout(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-block:
		case <-r.Context().Done():
			// Never answer: an empty 200 sent as the client gives up can win the race and
			// surface as a JSON error instead of the deadline.
			panic(http.ErrAbortHandler)
		}
	}))
	defer srv.Close()
	defer close(block)
	o := SelfOptions{Current: "0.1.0", Release: true, GOOS: "linux", GOARCH: "amd64", APIURL: srv.URL + "/api",
		DownloadBase: srv.URL, Client: srv.Client(), Timeout: 50 * time.Millisecond}
	start := time.Now()
	if _, err := SelfUpdate(context.Background(), o); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("%v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("timeout not honoured")
	}
}

func TestExtractBinary(t *testing.T) {
	if _, err := extractBinary(tarGz(t, map[string]string{"LICENSE": "x"}), "linux"); err == nil || !strings.Contains(err.Error(), "no simple-events in the archive") {
		t.Fatalf("%v", err)
	}
	if _, err := extractBinary(zipOf(t, map[string]string{"LICENSE": "x"}), "windows"); err == nil || !strings.Contains(err.Error(), "no simple-events.exe") {
		t.Fatalf("%v", err)
	}
	if _, err := extractBinary([]byte("not an archive"), "linux"); err == nil {
		t.Fatal("want an error")
	}
	if _, err := extractBinary([]byte("not an archive"), "windows"); err == nil {
		t.Fatal("want an error")
	}
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	_, _ = gz.Write([]byte("not a tar stream, but long enough to be read as a header block....................."))
	_ = gz.Close()
	if _, err := extractBinary(b.Bytes(), "linux"); err == nil {
		t.Fatal("want an error")
	}
	if _, err := readCapped(strings.NewReader("abcd"), 3); err == nil {
		t.Fatal("cap not enforced")
	}
}

func TestArchiveName(t *testing.T) {
	if got := ArchiveName("v1.2.3", "darwin", "arm64"); got != "simple-events_1.2.3_darwin_arm64.tar.gz" {
		t.Fatal(got)
	}
	if got := ArchiveName("1.2.3", "windows", "amd64"); got != "simple-events_1.2.3_windows_amd64.zip" {
		t.Fatal(got)
	}
	if printable("a\x1bb\n") != "ab" {
		t.Fatal("printable")
	}
}
