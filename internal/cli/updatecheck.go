package cli

import (
	"runtime"
	"strings"

	"github.com/spf13/cobra"

	"github.com/LuD1161/SimpleEvents/internal/config"
	"github.com/LuD1161/SimpleEvents/internal/update"
	"github.com/LuD1161/SimpleEvents/internal/version"
)

// startUpdateCheck starts the background update check (internal/update) for the command about to run, unless
// that command is one the check skips. It returns nil when nothing was started.
//
// Exit behaviour: Main calls Finish after the command returns. Finish waits only while the check is still within
// its one-second timeout, counted from the start of the run, so a command that takes longer than a second is
// never held at all, and a faster one is held at most until the second is up, and only when the answer has not
// come in yet.
func startUpdateCheck(env *Env, cmd *cobra.Command) *update.Pending {
	if update.Endpoint == "" || !wantUpdateCheck(cmd) {
		return nil
	}
	return update.Run(env.Ctx, update.Options{
		Endpoint: update.Endpoint,
		Version:  version.String(),
		GOOS:     runtime.GOOS,
		GOARCH:   runtime.GOARCH,
		CacheDir: update.DefaultCacheDir(),
		Log:      env.log(),
	})
}

// wantUpdateCheck reports whether cmd is a command the update check runs for: one of the working commands
// (not the root, --version, version, help, completion, or update, which asks for itself), not a live stream (generate --rate), and not a run
// whose --config file says update_check: false. The environment switches are checked by update.Run.
func wantUpdateCheck(cmd *cobra.Command) bool {
	if cmd == nil || !cmd.HasParent() || cmd.Parent().HasParent() {
		return false
	}
	switch name := cmd.Name(); {
	case name == "help", name == "version", name == "completion", name == "update", strings.HasPrefix(name, "__"):
		return false
	case name == "generate":
		if rate, err := cmd.Flags().GetFloat64("rate"); err == nil && rate > 0 {
			return false
		}
	}
	if f := cmd.Flags().Lookup(configSpec.Long); f != nil && f.Changed && !config.UpdateCheckAllowed(f.Value.String()) {
		return false
	}
	return true
}
