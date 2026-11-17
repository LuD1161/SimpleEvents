// Command corpus-tools rebuilds the files in corpus/ from their public sources. See corpus/SOURCES.md.
package main

import (
	"os"

	"github.com/LuD1161/SimpleEvents/internal/corpus"
)

func main() {
	os.Exit(corpus.Run(os.Args[1:], os.Stdout, os.Stderr, os.Getenv, corpus.Config{}))
}
