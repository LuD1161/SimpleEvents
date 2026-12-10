package cli

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/update"
	"github.com/LuD1161/SimpleEvents/internal/version"
)

// releaseServer serves a fake latest release, v0.2.0, for this platform and points the update command at it, at a
// copy of an executable in a temp folder (never the test binary), running as release version current.
func releaseServer(t *testing.T, current string, corrupt bool) (exe string) {
	t.Helper()
	const tag = "v0.2.0"
	ver := strings.TrimPrefix(tag, "v")
	name := update.ArchiveName(ver, runtime.GOOS, runtime.GOARCH)
	archive := archiveFor(t, runtime.GOOS, "new binary")
	sums := fmt.Sprintf("%x  %s\n", sha256.Sum256(archive), name)
	if corrupt {
		archive = append(archive, 0)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api":
			_, _ = fmt.Fprintf(w, `{"tag_name":%q,"assets":[{"name":%q},{"name":"checksums.txt"}]}`, tag, name)
		case "/dl/" + tag + "/checksums.txt":
			_, _ = w.Write([]byte(sums))
		case "/dl/" + tag + "/" + name:
			_, _ = w.Write(archive)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	exe = filepath.Join(t.TempDir(), "simple-events")
	if err := os.WriteFile(exe, []byte("old binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	oldC, oldE, oldA, oldD, oldV := selfUpdateClient, selfUpdateExe, selfUpdateAPI, selfUpdateDownloadBase, version.Version
	selfUpdateClient, selfUpdateExe, selfUpdateAPI, selfUpdateDownloadBase, version.Version = srv.Client(), exe, srv.URL+"/api", srv.URL+"/dl", current
	t.Cleanup(func() {
		selfUpdateClient, selfUpdateExe, selfUpdateAPI, selfUpdateDownloadBase, version.Version = oldC, oldE, oldA, oldD, oldV
	})
	return exe
}

func archiveFor(t *testing.T, goos, body string) []byte {
	t.Helper()
	var b bytes.Buffer
	if goos == "windows" {
		zw := zip.NewWriter(&b)
		w, err := zw.Create("simple-events.exe")
		if err == nil {
			_, err = w.Write([]byte(body))
		}
		if err == nil {
			err = zw.Close()
		}
		if err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "simple-events", Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	_, _ = tw.Write([]byte(body))
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestUpdateCommand(t *testing.T) {
	exe := releaseServer(t, "0.1.0", false)
	r := run(t, "update", "--check")
	if r.code != ExitUpdateAvailable || r.out != "simple-events: update available: v0.1.0 -> v0.2.0 (run `simple-events update`)\n" {
		t.Fatalf("%+v", r)
	}
	if b, _ := os.ReadFile(exe); string(b) != "old binary" {
		t.Fatal("--check changed the executable")
	}
	r = run(t, "update")
	if r.code != 0 || r.out != "simple-events: updated v0.1.0 -> v0.2.0\n" {
		t.Fatalf("%+v", r)
	}
	if b, _ := os.ReadFile(exe); string(b) != "new binary" {
		t.Fatalf("not replaced: %q", b)
	}
}

func TestUpdateCommandUpToDate(t *testing.T) {
	releaseServer(t, "0.2.0", false)
	for _, args := range [][]string{{"update", "--check"}, {"update"}} {
		if r := run(t, args...); r.code != 0 || r.out != "simple-events: already up to date (v0.2.0)\n" {
			t.Fatalf("%v: %+v", args, r)
		}
	}
}

func TestUpdateCommandChecksumMismatch(t *testing.T) {
	exe := releaseServer(t, "0.1.0", true)
	r := run(t, "update")
	if r.code != 1 || !strings.Contains(r.err, "checksum mismatch") || r.out != "" {
		t.Fatalf("%+v", r)
	}
	if b, _ := os.ReadFile(exe); string(b) != "old binary" {
		t.Fatal("changed despite the mismatch")
	}
}

// A `go install` or source build (no version linked in) is never replaced; the user gets the go install command.
func TestUpdateCommandGoInstallBuild(t *testing.T) {
	exe := releaseServer(t, "dev", false)
	r := run(t, "update")
	if r.code != 1 || !strings.Contains(r.err, update.GoInstallCommand) || !strings.Contains(r.err, "go install") {
		t.Fatalf("%+v", r)
	}
	if b, _ := os.ReadFile(exe); string(b) != "old binary" {
		t.Fatal("changed")
	}
	// --check on a build without a comparable version fails the same way.
	if r := run(t, "update", "--check"); r.code != 1 || !strings.Contains(r.err, update.GoInstallCommand) {
		t.Fatalf("%+v", r)
	}
}

func TestUpdateCommandUnwritable(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a folder the user cannot write")
	}
	exe := releaseServer(t, "0.1.0", false)
	dir := filepath.Dir(exe)
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	r := run(t, "update")
	if r.code != 1 || !strings.Contains(r.err, "cannot write to the folder") || !strings.Contains(r.err, "sudo simple-events update") ||
		!strings.Contains(r.err, "SIMPLE_EVENTS_INSTALL_DIR") {
		t.Fatalf("%+v", r)
	}
}

func TestUpdateCommandErrors(t *testing.T) {
	releaseServer(t, "0.1.0", false)
	selfUpdateAPI = strings.Replace(selfUpdateAPI, "/api", "/missing", 1)
	if r := run(t, "update", "--check"); r.code != 1 || !strings.Contains(r.err, "status 404") {
		t.Fatalf("%+v", r)
	}
	if r := run(t, "update", "--timeout", "0s"); r.code != 2 || !strings.Contains(r.err, "--timeout must be positive") {
		t.Fatalf("%+v", r)
	}
	if r := run(t, "update", "extra"); r.code != 2 {
		t.Fatalf("%+v", r)
	}
}

func TestUpdateInHelp(t *testing.T) {
	r := run(t, "--help")
	if !strings.Contains(r.out, "\n  update     update this binary to the latest release") {
		t.Fatal(r.out)
	}
}
