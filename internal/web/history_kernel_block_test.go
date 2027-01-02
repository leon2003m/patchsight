package web

import (
	"strings"
	"testing"

	"patchsight/internal/store"
)

// One kernel update week (120000 fixed) must not set the scale of the ordinary weeks:
// the ordinary lines leave the kernel out, the kernel has its own block, and the key numbers
// of the ordinary block are totals with "of which kernel".
func TestTrendsKernelWeekHasItsOwnBlock(t *testing.T) {
	t.Parallel()
	var weeks []store.HistTrendWeek
	for i := 0; i < 8; i++ {
		w := store.HistTrendWeek{Start: int64(i) * 7 * 86400, Opened: 300, Fixed: 250, Snapshot: int64(i)*7*86400 + 86400}
		if i == 6 {
			w.Opened, w.Fixed, w.KernelOpened, w.KernelFixed = 9000, 120250, 8700, 120000
		}
		weeks = append(weeks, w)
	}
	ord := buildOpenedFixedBlock(weeks)
	ker := buildKernelBlock(weeks)
	if !ord.Draw || !ker.Draw {
		t.Fatal("charts are not drawn")
	}
	if strings.Contains(ord.Chart.Label, "120") || !strings.Contains(ker.Chart.Label, "120") {
		t.Errorf("ordinary chart description %q, kernel chart %q", ord.Chart.Label, ker.Chart.Label)
	}
	var cards []string
	for _, k := range ord.KPIs {
		for _, it := range k.Items {
			cards = append(cards, it.Value+" "+it.Label)
		}
	}
	all := strings.Join(cards, "|")
	if !strings.Contains(all, "of which kernel: 8,700") && !strings.Contains(all, "of which kernel: 8700") {
		t.Errorf("the key numbers do not say how much is kernel: %s", all)
	}
}
