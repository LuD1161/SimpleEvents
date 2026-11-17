package all

import (
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/core/coretest"
)

// Every linked source is checked automatically: a new source cannot forget to produce plain JSON records.
func TestEverySourceEmitsPlainJSON(t *testing.T) {
	if len(core.Default.Sources()) == 0 {
		t.Fatal("no sources linked")
	}
	for _, s := range core.Default.Sources() {
		t.Run(s.Name(), func(t *testing.T) { coretest.AssertSourcePlain(t, s) })
	}
}
