//go:build race

package cli

// raceOn is true in a test binary built with -race. Sweeps that run the generator hundreds of times skip under it:
// the race detector multiplies their time and they run without it in the no-race and gate jobs.
const raceOn = true
