//go:build !race

package cli

// raceOn is true in a test binary built with -race.
const raceOn = false
