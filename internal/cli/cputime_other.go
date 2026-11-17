//go:build !unix

package cli

import "time"

func cpuTime() time.Duration { return 0 }
