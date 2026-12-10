package update

// Self-update: the `simple-events update` command. Unlike the background check above, it runs only when the user
// asks for it, so the environment switches that turn the check off (SIMPLE_EVENTS_NO_UPDATE_CHECK, DO_NOT_TRACK,
// CI) do not apply.
//
// It asks the GitHub releases API for the latest published release, and when that is newer than the running
// version it downloads the release archive for this OS and CPU and the release's checksums.txt from the
// project's GitHub release downloads, checks the archive's SHA-256 against checksums.txt (a missing entry or a
// mismatch stops the update), unpacks the binary and swaps it in for the running executable with a rename in
// the executable's own folder. Every request goes over HTTPS to the hosts of ReleaseAPI and DownloadBase, or to
// the GitHub hosts their redirects lead to (releaseAssetHosts); any other URL is refused.

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// ReleaseAPI is the GitHub API URL of the latest published release (drafts and prereleases excluded by GitHub).
// A variable only so a fork can link in its own with -ldflags -X; it is not read from the environment.
var ReleaseAPI = "https://api.github.com/repos/LuD1161/SimpleEvents/releases/latest"

// DownloadBase is the folder release assets are downloaded from: <DownloadBase>/v<version>/<asset>, the URLs
// install.sh uses. Same linking rule as ReleaseAPI.
var DownloadBase = "https://github.com/LuD1161/SimpleEvents/releases/download"

// GoInstallCommand is how a binary built with `go install` (or from a checkout) is updated instead.
const GoInstallCommand = "go install github.com/LuD1161/SimpleEvents/cmd/simple-events@latest"

// SelfUpdateTimeout bounds a whole update, API request to the replaced binary, when Options leave it at 0.
const SelfUpdateTimeout = 2 * time.Minute

// releaseAssetHosts are the hosts GitHub redirects release downloads to.
var releaseAssetHosts = []string{"objects.githubusercontent.com", "release-assets.githubusercontent.com", "github-releases.githubusercontent.com"}

// Size caps on what is read from the network. A release archive today is a few MB; the caps only stop a broken
// or hostile answer from filling memory.
const (
	maxReleaseJSON = 1 << 20
	maxChecksums   = 64 << 10
	maxArchive     = 200 << 20
	maxBinary      = 400 << 20
)

// ErrNotRelease means the running binary was not built by a release (no version linked in): it came from
// `go install` or a source checkout, and is updated with GoInstallCommand, not replaced in place.
var ErrNotRelease = errors.New("not a release build")

// ErrNotWritable means the running executable's folder cannot be written, so the binary cannot be swapped.
var ErrNotWritable = errors.New("executable folder not writable")

// SelfOptions are the inputs of one `update` run. Everything outside the process is injectable for tests.
type SelfOptions struct {
	Current string // the running version, as version.String() reports it
	// Release is true for a binary built by a release (a version linked in with -ldflags). False refuses to
	// replace the binary (ErrNotRelease), because `go install` owns it.
	Release bool
	GOOS    string
	GOARCH  string
	// CheckOnly reports the latest version and changes nothing.
	CheckOnly bool
	// Exe is the executable to replace; "" uses os.Executable with symlinks resolved.
	Exe string
	// APIURL and DownloadBase override ReleaseAPI and DownloadBase ("" uses them).
	APIURL       string
	DownloadBase string
	// Client sends the requests; nil uses a client with the proxy settings from the environment. Its redirect
	// policy is always replaced by the host check.
	Client *http.Client
	// Timeout bounds the whole update; 0 uses SelfUpdateTimeout.
	Timeout time.Duration
	// Log receives debug timings; nil logs nothing.
	Log *slog.Logger
}

// SelfResult is what an update found and did.
type SelfResult struct {
	Current string // the running version, without a leading "v"
	Latest  string // the latest release, without a leading "v"
	Newer   bool   // Latest is newer than Current
	Updated bool   // the executable was replaced
	Path    string // the executable replaced (when Updated)
	// Leftover is a file the update could not remove (Windows keeps the old executable until it exits); "" when
	// there is none.
	Leftover string
}

// githubRelease is the part of the GitHub release object the update reads.
type githubRelease struct {
	TagName    string         `json:"tag_name"`
	Draft      bool           `json:"draft"`
	Prerelease bool           `json:"prerelease"`
	Assets     []releaseAsset `json:"assets"`
}

type releaseAsset struct {
	Name string `json:"name"`
}

// ArchiveName is the release archive for a platform, as .goreleaser.yaml names it.
func ArchiveName(version, goos, goarch string) string {
	ext := ".tar.gz"
	if goos == "windows" {
		ext = ".zip"
	}
	return "simple-events_" + strings.TrimPrefix(version, "v") + "_" + goos + "_" + goarch + ext
}

// SelfUpdate checks for, and unless o.CheckOnly installs, the latest release.
func SelfUpdate(ctx context.Context, o SelfOptions) (SelfResult, error) {
	res := SelfResult{Current: strings.TrimPrefix(o.Current, "v")}
	if !o.CheckOnly && !o.Release {
		return res, ErrNotRelease
	}
	if _, ok := parse(o.Current); !ok {
		return res, fmt.Errorf("the running version %q is not a release version; %w", o.Current, ErrNotRelease)
	}
	if o.APIURL == "" {
		o.APIURL = ReleaseAPI
	}
	if o.DownloadBase == "" {
		o.DownloadBase = DownloadBase
	}
	if o.Timeout <= 0 {
		o.Timeout = SelfUpdateTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	g, err := newGetter(o)
	if err != nil {
		return res, err
	}

	start := time.Now()
	body, err := g.get(ctx, o.APIURL, maxReleaseJSON)
	if err != nil {
		return res, fmt.Errorf("latest release: %w", err)
	}
	var rel githubRelease
	if err := json.Unmarshal(body, &rel); err != nil {
		return res, fmt.Errorf("latest release: %w", err)
	}
	if rel.Draft || rel.Prerelease {
		return res, errors.New("latest release: the API returned a draft or prerelease")
	}
	if _, ok := parse(rel.TagName); !ok || !strings.HasPrefix(rel.TagName, "v") {
		return res, fmt.Errorf("latest release: tag %q is not a version", printable(rel.TagName))
	}
	res.Latest = strings.TrimPrefix(rel.TagName, "v")
	res.Newer = Compare(res.Current, res.Latest) < 0
	g.debug("update: latest release", "latest", res.Latest, "current", res.Current, "elapsed", time.Since(start))
	if o.CheckOnly || !res.Newer {
		return res, nil
	}

	archive := ArchiveName(res.Latest, o.GOOS, o.GOARCH)
	if !slices.ContainsFunc(rel.Assets, func(a releaseAsset) bool { return a.Name == archive }) {
		return res, fmt.Errorf("release v%s has no %s for %s/%s; nothing was changed", res.Latest, archive, o.GOOS, o.GOARCH)
	}
	exe := o.Exe
	if exe == "" {
		if exe, err = os.Executable(); err != nil {
			return res, fmt.Errorf("locate the running executable: %w", err)
		}
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return res, fmt.Errorf("locate the running executable: %w", err)
	}
	dir := filepath.Dir(exe)
	tmp, err := os.CreateTemp(dir, ".simple-events-update-*")
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return res, fmt.Errorf("%w: %s", ErrNotWritable, dir)
		}
		return res, fmt.Errorf("prepare the new executable in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName) // gone already after a successful rename
	}()

	base := strings.TrimSuffix(o.DownloadBase, "/") + "/v" + res.Latest + "/"
	start = time.Now()
	sums, err := g.get(ctx, base+"checksums.txt", maxChecksums)
	if err != nil {
		return res, fmt.Errorf("download checksums.txt: %w", err)
	}
	want, err := checksumFor(sums, archive)
	if err != nil {
		return res, err
	}
	data, err := g.get(ctx, base+archive, maxArchive)
	if err != nil {
		return res, fmt.Errorf("download %s: %w", archive, err)
	}
	got := sha256.Sum256(data)
	if hex.EncodeToString(got[:]) != want {
		return res, fmt.Errorf("checksum mismatch for %s (got %x, want %s); nothing was changed", archive, got, want)
	}
	g.debug("update: downloaded and verified", "archive", archive, "bytes", len(data), "elapsed", time.Since(start))

	bin, err := extractBinary(data, o.GOOS)
	if err != nil {
		return res, fmt.Errorf("unpack %s: %w", archive, err)
	}
	if _, err := tmp.Write(bin); err != nil {
		return res, fmt.Errorf("write the new executable: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return res, fmt.Errorf("write the new executable: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return res, fmt.Errorf("write the new executable: %w", err)
	}
	mode := fs.FileMode(0o755)
	if st, err := os.Stat(exe); err == nil {
		mode = st.Mode().Perm() | 0o111
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		return res, fmt.Errorf("make the new executable runnable: %w", err)
	}
	leftover, err := replaceExe(tmpName, exe, o.GOOS)
	if err != nil {
		return res, err
	}
	res.Updated, res.Path, res.Leftover = true, exe, leftover
	return res, nil
}

// replaceExe moves the new executable at tmp over exe. Elsewhere a rename replaces the file atomically, even
// while it runs. Windows refuses to overwrite or delete a running executable but allows renaming it, so there
// the old file is first moved aside to exe+".old" (removed by the next update, or now if Windows allows it) and
// the new one renamed into place; if that second rename fails the old file is moved back.
func replaceExe(tmp, exe, goos string) (leftover string, err error) {
	if goos != "windows" {
		if err := os.Rename(tmp, exe); err != nil {
			return "", fmt.Errorf("replace %s: %w", exe, err)
		}
		return "", nil
	}
	old := exe + ".old"
	_ = os.Remove(old) // a leftover of an earlier update
	if err := os.Rename(exe, old); err != nil {
		return "", fmt.Errorf("move the running executable aside (%s): %w; download the .zip from the releases page and replace it by hand", exe, err)
	}
	if err := os.Rename(tmp, exe); err != nil {
		_ = os.Rename(old, exe)
		return "", fmt.Errorf("replace %s: %w", exe, err)
	}
	if err := os.Remove(old); err != nil {
		return old, nil
	}
	return "", nil
}

// checksumFor finds archive's SHA-256 in a checksums.txt ("<hex>  <name>" lines, sha256sum format).
func checksumFor(sums []byte, archive string) (string, error) {
	for _, ln := range strings.Split(string(sums), "\n") {
		f := strings.Fields(ln)
		if len(f) != 2 || strings.TrimPrefix(f[1], "*") != archive {
			continue
		}
		h := strings.ToLower(f[0])
		if b, err := hex.DecodeString(h); err != nil || len(b) != sha256.Size {
			return "", fmt.Errorf("checksums.txt: the entry for %s is not a SHA-256", archive)
		}
		return h, nil
	}
	return "", fmt.Errorf("%s is not listed in checksums.txt; nothing was changed", archive)
}

// extractBinary returns the simple-events executable (simple-events.exe on Windows) from a release archive:
// .zip on Windows, .tar.gz elsewhere. Only a regular file at the top level counts.
func extractBinary(data []byte, goos string) ([]byte, error) {
	name := "simple-events"
	if goos == "windows" {
		name += ".exe"
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return nil, err
		}
		for _, f := range zr.File {
			if f.Name != name || !f.Mode().IsRegular() {
				continue
			}
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			defer func() { _ = rc.Close() }()
			return readCapped(rc, maxBinary)
		}
		return nil, fmt.Errorf("no %s in the archive", name)
	}
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("no %s in the archive", name)
		}
		if err != nil {
			return nil, err
		}
		if h.Name == name && h.Typeflag == tar.TypeReg {
			return readCapped(tr, maxBinary)
		}
	}
}

// readCapped reads all of r, failing when it holds more than limit bytes.
func readCapped(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("larger than %d bytes", limit)
	}
	return b, nil
}

// getter sends the update's GET requests, to allowed hosts over HTTPS only.
type getter struct {
	client  *http.Client
	allowed []string
	ua      string
	log     *slog.Logger
}

func newGetter(o SelfOptions) (*getter, error) {
	g := &getter{ua: UserAgent(o.Current, o.GOOS, o.GOARCH), log: o.Log, allowed: slices.Clone(releaseAssetHosts)}
	for _, s := range []string{o.APIURL, o.DownloadBase} {
		if !safeURL(s) {
			return nil, fmt.Errorf("refusing release URL %q: not an https URL", printable(s))
		}
		u, _ := url.Parse(s) // safeURL parsed it
		g.allowed = append(g.allowed, u.Host)
	}
	c := &http.Client{}
	if o.Client != nil {
		*c = *o.Client
	} else {
		c.Transport = http.DefaultTransport.(*http.Transport).Clone() // honours HTTPS_PROXY and NO_PROXY
	}
	c.Jar = nil
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		return g.check(req.URL)
	}
	g.client = c
	return g, nil
}

// check accepts an https URL on an allowed host.
func (g *getter) check(u *url.URL) error {
	if u.Scheme != "https" || !slices.Contains(g.allowed, u.Host) {
		return fmt.Errorf("refusing %s://%s: not an official release host over https", u.Scheme, printable(u.Host))
	}
	return nil
}

// get fetches u and returns its body, at most limit bytes.
func (g *getter) get(ctx context.Context, u string, limit int64) ([]byte, error) {
	pu, err := url.Parse(u)
	if err != nil {
		return nil, err
	}
	if err := g.check(pu); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", g.ua)
	res, err := g.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP status %d", pu.Path, res.StatusCode)
	}
	return readCapped(res.Body, limit)
}

func (g *getter) debug(msg string, args ...any) {
	if g.log != nil {
		g.log.Debug(msg, args...)
	}
}

// printable keeps the printable ASCII of s, at most 80 bytes, for an error message that echoes a server value.
func printable(s string) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < 80; i++ {
		if s[i] >= ' ' && s[i] < 0x7f {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}
