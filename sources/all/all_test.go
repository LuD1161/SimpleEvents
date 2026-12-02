package all

import (
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// Every linked source is checked automatically: a new source cannot forget to produce plain JSON records.
func TestEverySourceEmitsPlainJSON(t *testing.T) {
	if len(sdk.Sources()) == 0 {
		t.Fatal("no sources linked")
	}
	for _, s := range sdk.Sources() {
		t.Run(s.Name(), func(t *testing.T) { sdktest.AssertSourcePlain(t, s) })
	}
}
