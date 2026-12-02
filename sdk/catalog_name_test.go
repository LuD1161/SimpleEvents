package sdk_test

import (
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/sdk"
)

func TestEventCatalogNameAndDeprecatedID(t *testing.T) {
	name := func(r map[string]any) (string, bool) { return "n", true }
	old := func(r map[string]any) (string, bool) { return "o", true }
	if got, _ := (sdk.EventCatalog{EventName: name, EventID: old}).Namer()(nil); got != "n" {
		t.Fatalf("EventName wins: %q", got)
	}
	if got, _ := (sdk.EventCatalog{EventID: old}).Namer()(nil); got != "o" {
		t.Fatalf("deprecated EventID still read: %q", got)
	}
	if (sdk.EventCatalog{}).Namer() != nil {
		t.Fatal("no namer")
	}
	// Registering a catalog makes its event names available to scenario anchors.
	sdk.RegisterEventCatalog(sdk.EventCatalog{Kind: "zz.sdk_test", EventID: old})
	if got, ok := core.EventName(&sdk.Ev{Source: "zz.sdk_test", Record: map[string]any{}}); !ok || got != "o" {
		t.Fatalf("event name %q %v", got, ok)
	}
	if sdk.ClassAttack != core.ClassAttack || sdk.ClassBenignControl != "benign_control" {
		t.Fatal("class constants")
	}
}
