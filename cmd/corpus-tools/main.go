// Command corpus-tools rebuilds the files in corpus/ from their public sources. See corpus/SOURCES.md.
package main

import (
	"os"

	"github.com/LuD1161/SimpleEvents/internal/corpus"
)

// exit is os.Exit; tests replace it to observe the exit code.
var exit = os.Exit

func main() {
	exit(corpus.Run(os.Args[1:], os.Stdout, os.Stderr, os.Getenv, corpus.Config{}))
}
