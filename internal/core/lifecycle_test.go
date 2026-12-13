package core

import (
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/lifecycle"
)

func TestLifecyclePrincipalLookup(t *testing.T) {
	b := lifecycle.NewBuilder(1, 0, 86400e6, lifecycle.Policy{LookbackDays: 1})
	b.AddPrincipal("k1", "111111111111", "deploy")
	b.AddPrincipal("k2", "222222222222", "deploy")
	l := NewLifecycle(b.Freeze())
	if id, ok := l.Principal("222222222222", "deploy"); !ok || id != 1 {
		t.Fatalf("got %d %v", id, ok)
	}
	if _, ok := l.Principal("111111111111", "other"); ok {
		t.Fatal("found a principal that was never planned")
	}
	var none *Lifecycle
	if _, ok := none.Principal("111111111111", "deploy"); ok {
		t.Fatal("nil plan found a principal")
	}
}
