package store

import (
	"fmt"
	"math/rand"
	"reflect"
	"slices"
	"testing"
)

// TestTopAggsEqualsTheSortedPrefix: the rows of a page cut from topAggs are the rows of a full sort, for every sort, both
// directions and page sizes below and above a quarter of the rows.
func TestTopAggsEqualsTheSortedPrefix(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewSource(1))
	mk := func(n int) []*cveAgg {
		as := make([]*cveAgg, n)
		for i := range as {
			a := &cveAgg{ID: fmt.Sprintf("CVE-2026-%05d-%d", rng.Intn(100000), i), N: 1 + rng.Intn(5), Hosts: rng.Intn(4), KEV: rng.Intn(9) == 0, EPSS: float64(rng.Intn(5)) / 10}
			a.T[rng.Intn(len(a.T))] = a.N
			a.S[rng.Intn(len(a.S))] = a.N
			as[i] = a
		}
		return as
	}
	for _, sort := range []string{"", "id", "priority", "severity", "hosts", "findings", "kev", "epss", "whynow", "fix"} {
		for _, desc := range []bool{false, true} {
			spec := CVESpec{Sort: sort, Desc: desc}
			cmpf := func(a, b *cveAgg) int { return cmpAgg(spec, a, b) }
			for _, n := range []int{0, 1, 5, 25, 60, 400, 5000} {
				as := mk(400)
				want := slices.Clone(as)
				slices.SortFunc(want, cmpf)
				got := topAggs(slices.Clone(as), n, cmpf)
				if n == 0 {
					if len(got) != 0 {
						t.Fatalf("sort %q n=0: %d rows", sort, len(got))
					}
					continue
				}
				if k := min(n, len(want)); !reflect.DeepEqual(got[:k], want[:k]) {
					t.Fatalf("sort %q desc=%v n=%d: the first rows differ", sort, desc, n)
				}
			}
		}
	}
}
