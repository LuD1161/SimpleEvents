//go:build race

package cli

// raceOn is true in a test binary built with -race. The lifecycle gates check one seed under it, and the scenario
// file sweep skips: the race detector multiplies their time, and CI runs them in full without it (the no-race
// shard's cli-gates step).
const raceOn = true
