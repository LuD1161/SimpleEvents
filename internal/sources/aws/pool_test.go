package aws

import (
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

// The CI session pool must stay bounded: in stream mode the window is seconds of event time wide, so no
// session ever expires mid-run and the pool would otherwise grow with every minted session .
func TestCIPoolStaysBounded(t *testing.T) {
	c := core.NewCtx(1)
	for i := 0; i < 4000; i++ {
		ciActor(c, end+float64(i), prod(c)) // one second apart; sessions expire at ts+3600, so nothing does here
		p := pool(c)
		if len(p.sessions) > 64 {
			t.Fatalf("after %d calls the CI pool holds %d sessions; want at most 64", i+1, len(p.sessions))
		}
	}
	reused, minted := 0, 0
	for i := 0; i < 100; i++ {
		if _, ev := ciActor(c, end, prod(c)); ev == nil {
			reused++
		} else {
			minted++
		}
	}
	if reused < 90 {
		t.Fatalf("eviction broke reuse: %d of 100 calls minted a session", minted)
	}
}
