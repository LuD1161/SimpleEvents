//go:build !unix

package telemetry

// peakRSS is 0 where getrusage does not exist.
func peakRSS() int64 { return 0 }
