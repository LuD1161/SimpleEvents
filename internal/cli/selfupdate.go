package cli

import (
	"errors"
	"net/http"
	"runtime"
	"time"

	"github.com/spf13/pflag"

	"github.com/LuD1161/SimpleEvents/internal/update"
	"github.com/LuD1161/SimpleEvents/internal/version"
)

// ExitUpdateAvailable is the exit code of `update --check` when a newer release exists: distinct from 1 (an
// error) and 2 (a usage error), so a script can tell "update available" from "the check failed".
const ExitUpdateAvailable = 10

// Test hooks: the HTTP client, the executable to replace and the release URLs; zero values use the real ones.
var (
	selfUpdateClient       *http.Client
	selfUpdateExe          string
	selfUpdateAPI          string
	selfUpdateDownloadBase string
)

func newUpdate() *Command {
	var check bool
	var timeout time.Duration
	specs := []Spec{
		{"check", "", "", "", "only report whether a newer release exists; change nothing. Exit code 0 when up to date, " +
			"10 when a newer release exists, 1 when the check failed"},
		{"timeout", "", "DURATION", update.SelfUpdateTimeout.String(), "the longest the whole update may take, download included"},
	}
	return &Command{Name: "update", Summary: "update this binary to the latest release, verified against its checksums; --check only reports",
		Usage: "update [--check] [flags]", Specs: specs,
		bind: func(fs *pflag.FlagSet) {
			fs.BoolVar(&check, "check", false, "")
			fs.DurationVar(&timeout, "timeout", update.SelfUpdateTimeout, "")
		},
		run: func(env *Env, _ []string) error {
			if timeout <= 0 {
				return &ExitError{Code: 2, Msg: "simple-events update: --timeout must be positive"}
			}
			if !check && !version.Linked() {
				return goInstallInstead()
			}
			r, err := update.SelfUpdate(env.Ctx, update.SelfOptions{
				Current: version.String(), Release: version.Linked(), GOOS: runtime.GOOS, GOARCH: runtime.GOARCH,
				CheckOnly: check, Exe: selfUpdateExe, APIURL: selfUpdateAPI, DownloadBase: selfUpdateDownloadBase,
				Client: selfUpdateClient, Timeout: timeout, Log: env.log(),
			})
			switch {
			case errors.Is(err, update.ErrNotRelease):
				return goInstallInstead()
			case errors.Is(err, update.ErrNotWritable):
				return fail("update: cannot write to the folder of this executable (%v). Run `sudo simple-events update`, "+
					"or reinstall into a folder you own: curl -fsSL https://raw.githubusercontent.com/LuD1161/SimpleEvents/main/install.sh | "+
					"SIMPLE_EVENTS_INSTALL_DIR=\"$HOME/.local/bin\" sh", err)
			case err != nil:
				return fail("update: %v", err)
			}
			switch {
			case !r.Newer:
				sayf(env.Stdout, "simple-events: already up to date (v%s)\n", r.Current)
			case check:
				sayf(env.Stdout, "simple-events: update available: v%s -> v%s (run `simple-events update`)\n", r.Current, r.Latest)
				return &ExitError{Code: ExitUpdateAvailable}
			default:
				sayf(env.Stdout, "simple-events: updated v%s -> v%s\n", r.Current, r.Latest)
				if r.Leftover != "" {
					env.log().Info("the old executable is still in use; delete " + r.Leftover + " once this command has exited (the next update also removes it)")
				}
			}
			return nil
		}}
}

// goInstallInstead is the answer for a binary built by `go install` or from a checkout: Go owns that file, so
// the update goes through Go too.
func goInstallInstead() error {
	return fail("update: this binary was built with `go install` or from source (version %s), not by a release, "+
		"so it is not replaced in place. Update it with: %s", version.String(), update.GoInstallCommand)
}
