package store

import (
	"context"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

// Scan limits of the last successful scan make the coverage unknown, in the host list and in the status view.
func TestScanLimitsCoverage(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	clean := func(name string, lang *inventory.LangScan) HostSnapshot {
		return HostSnapshot{Name: name, ZabbixID: name, PackagesAt: s.now(), Origin: &inventory.Origins{Known: true}, Files: &inventory.Result[string]{},
			Procs: &inventory.Result[string]{}, ContainersKnown: true, Lang: lang}
	}
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{clean("a", &inventory.LangScan{GeneratedAt: time.Now()}), clean("b", &inventory.LangScan{GeneratedAt: time.Now()}), clean("c", &inventory.LangScan{GeneratedAt: time.Now(), Truncated: true})}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveScanLimits(ctx, "a", "h", "db", nil, true, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveScanLimits(ctx, "b", "h", "db", nil, true, []string{LimitOSUnknown}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveScan(ctx, "c", "h", "db", nil); err != nil {
		t.Fatal(err)
	}
	hs, err := s.HostStatus(ctx)
	if err != nil || len(hs) != 3 {
		t.Fatalf("%v %v", hs, err)
	}
	if a := hs[0]; a.CoverageState != StateOK || len(a.ScanLimits) != 0 {
		t.Errorf("a: %+v", a)
	}
	if b := hs[1]; b.CoverageState != StateUnknown || len(b.ScanLimits) != 1 || b.ScanLimits[0] != LimitOSUnknown {
		t.Errorf("b: %+v", b)
	}
	if c := hs[2]; c.CoverageState != StateUnknown || len(c.ScanLimits) != 1 || c.ScanLimits[0] != LimitLangTruncated {
		t.Errorf("c: %+v", c)
	}
	// both together, in the host list as well
	if err := s.SaveScanLimits(ctx, "c", "h", "db", nil, true, []string{LimitOSEOL}); err != nil {
		t.Fatal(err)
	}
	l, _ := s.ListHosts(ctx)
	if got := l[2].ScanLimits; len(got) != 2 || got[0] != LimitOSEOL || got[1] != LimitLangTruncated || !l[2].CoverageUnknown() {
		t.Errorf("list c: %v", got)
	}
	// A failed scan keeps the limits of the last good one (old findings stay too).
	if err := s.SaveScanFailure(ctx, "b", "boom"); err != nil {
		t.Fatal(err)
	}
	if hs, _ := s.HostStatus(ctx); len(hs[1].ScanLimits) != 1 || hs[1].ScanState != ScanFailed {
		t.Errorf("after failure: %+v", hs[1])
	}
}

func TestLimitTextIsFixed(t *testing.T) {
	t.Parallel()
	for _, c := range []string{LimitOSEOL, LimitOSUnknown, LimitFindingsRejected, LimitFindingsCapped, LimitNoOS, LimitLangTruncated} {
		if got := LimitText(c); got == "" || got == c {
			t.Errorf("%s has no fixed sentence", c)
		}
	}
}
