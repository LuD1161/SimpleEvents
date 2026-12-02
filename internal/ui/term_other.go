//go:build !(linux || darwin || freebsd || netbsd || openbsd)

package ui

import "os"

// terminalColumns reports no terminal on platforms without the window-size call: output stays plain.
func terminalColumns(*os.File) int { return 0 }

func isTerminal(*os.File) bool { return false }
