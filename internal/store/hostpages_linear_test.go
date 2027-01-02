package store

import (
	"context"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

// The time of the software page grows with the number of packages, not with its square. Not parallel: it
// compares two timings.
func TestHostSoftwarePageTimeIsLinear(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	const small, factor = 500, 8
	long := strings.Repeat("x", 200) // long names make a copy of all of them expensive
	var snaps []HostSnapshot
	for i, n := range []int{small, small * factor} {
		h := HostSnapshot{Name: fmt.Sprintf("h%d", i), ZabbixID: fmt.Sprint(i)}
		for p := range n {
			name := fmt.Sprintf("package-%06d-%s", p, long)
			h.Packages = append(h.Packages, inventory.Package{Name: name, Version: "1", Arch: "amd64", SourceName: name, SourceVersion: "1"})
		}
		snaps = append(snaps, h)
	}
	if err := s.ReplaceSnapshot(ctx, snaps); err != nil {
		t.Fatal(err)
	}
	fastest := func(host string, want int) time.Duration {
		best := time.Duration(math.MaxInt64)
		for range 3 {
			start := time.Now()
			pg, err := s.HostSoftwarePageScoped(ctx, AllScope, host, HostSoftwareFilter{}, 0, 50)
			best = min(best, time.Since(start))
			if err != nil || pg.Total != want {
				t.Fatal(pg.Total, err)
			}
		}
		return best
	}
	fastest("h0", small) // the statements are prepared
	a, b := fastest("h0", small), fastest("h1", small*factor)
	t.Logf("%d packages %v, %d packages %v", small, a, small*factor, b)
	if b > 5*factor*a/2 { // linear is about factor, the square was several times that
		t.Errorf("%d packages take %v, %d take %v: not linear", small*factor, b, small, a)
	}
}
