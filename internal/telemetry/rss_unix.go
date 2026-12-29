//go:build unix

package telemetry

import (
	"runtime"
	"syscall"
)

// peakRSS is the process's peak resident memory in bytes: ru_maxrss, which macOS gives in bytes and the other
// Unix systems in kilobytes.
func peakRSS() int64 {
	var ru syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &ru) != nil {
		return 0
	}
	if runtime.GOOS == "darwin" || runtime.GOOS == "ios" {
		return int64(ru.Maxrss) //nolint:unconvert // Maxrss is int32 on some Unix systems
	}
	return int64(ru.Maxrss) * 1024 //nolint:unconvert // Maxrss is int32 on some Unix systems
}
