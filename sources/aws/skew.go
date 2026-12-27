package aws

import (
	"math"
	"sort"
	"sync"

	"github.com/LuD1161/SimpleEvents/sdk"
)

// zipfKey identifies one cumulative weight table: n ranks, exponent s.
type zipfKey struct {
	n int
	s float64
}

// zipfTable is the cumulative weights of ranks 1..n and their total.
type zipfTable struct {
	cum   []float64
	total float64
}

// zipfTables caches the cumulative Zipf weights per (n, s); a run uses a handful of sizes.
var zipfTables sync.Map

// skewIndex picks an index in [0, n) for aws.resource_skew: rank k+1 has weight 1/(k+1)^s. With the skew at 0
// it is the uniform pick every caller made before the key existed, drawing the same random number, so a
// configuration without the key generates the same events.
func skewIndex(c *sdk.Ctx, n int) int {
	var s float64
	if a := c.World.AWS; a != nil {
		s = a.ResourceSkew
	}
	if s <= 0 || n <= 1 {
		return c.Intn(n)
	}
	k := zipfKey{n, s}
	t, ok := zipfTables.Load(k)
	if !ok {
		cum := make([]float64, n)
		var sum float64
		for i := range n {
			sum += math.Pow(float64(i+1), -s)
			cum[i] = sum
		}
		t, _ = zipfTables.LoadOrStore(k, zipfTable{cum, sum})
	}
	z := t.(zipfTable)
	i := sort.SearchFloat64s(z.cum, c.Float()*z.total)
	if i >= n { // only on rounding at the very top
		i--
	}
	return i
}
