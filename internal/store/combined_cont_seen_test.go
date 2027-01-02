package store

import (
	"fmt"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

// ctrFinding returns the container finding of CVE-1 of host a, container web.
func (e *imgEnv) ctrFinding() (ListedFinding, bool) {
	e.t.Helper()
	l, err := e.s.ListCombined(e.ctx, CombinedFilter{CVE: "CVE-1"}, 50)
	if err != nil {
		e.t.Fatal(err)
	}
	for _, f := range l.Findings {
		if f.Container == "web" {
			return f, true
		}
	}
	return ListedFinding{}, false
}

func (e *imgEnv) wantSeen(at time.Time, sinceStart bool) {
	e.t.Helper()
	f, ok := e.ctrFinding()
	if !ok {
		e.t.Fatal("container finding not listed")
	}
	if f.FirstSeen != seenString(at.Unix()) || f.SeenSinceStart != sinceStart {
		e.t.Errorf("first seen %q since-start %v, want %s %v", f.FirstSeen, f.SeenSinceStart, at.UTC().Format(time.RFC3339), sinceStart)
	}
	verifyAggregates(e.t, e.s, "stored first seen of the container findings") // container_seen follows every step
}

func TestContainerFirstSeenBaselineIsLowerBound(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, true)
	d := imgDig(1)
	e.snap(host("a", ctr("web", d, "r/web", "")))
	e.tick()
	e.scan(d, nil, ifnd("CVE-1", "libx", "1", "HIGH", ""))
	// The container ran before recording started: the date is only the scan, and says so.
	e.wantSeen(e.clock, true)
}

func TestContainerFirstSeenNewDigestKeepsDate(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, true)
	d1, d2 := imgDig(1), imgDig(2)
	e.snap(host("a")) // known empty list: later containers are not baseline
	e.tick()
	e.snap(host("a", ctr("web", d1, "r/web", "")))
	t1 := e.clock
	e.scan(d1, nil, ifnd("CVE-1", "libx", "1", "HIGH", ""))
	e.wantSeen(t1, false)
	// The image is updated to a new digest that still has the CVE: not a new finding.
	e.clock = e.clock.Add(72 * time.Hour)
	e.snap(host("a", ctr("web", d2, "r/web", "")))
	e.scan(d2, nil, ifnd("CVE-1", "libx", "1.1", "HIGH", ""))
	e.wantSeen(t1, false)
}

func TestContainerFirstSeenFixedThenBackIsNew(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, true)
	d1, d2, d3 := imgDig(1), imgDig(2), imgDig(3)
	e.snap(host("a"))
	e.tick()
	e.snap(host("a", ctr("web", d1, "r/web", "")))
	e.scan(d1, nil, ifnd("CVE-1", "libx", "1", "HIGH", ""))
	e.tick()
	e.snap(host("a", ctr("web", d2, "r/web", "")))
	e.scan(d2, nil, ifnd("CVE-9", "liby", "1", "LOW", "")) // CVE-1 gone
	e.tick()
	e.snap(host("a", ctr("web", d3, "r/web", "")))
	t3 := e.clock
	e.scan(d3, nil, ifnd("CVE-1", "libx", "2", "HIGH", ""))
	e.wantSeen(t3, false)
}

func TestContainerFirstSeenRemovedAndReAdded(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, true)
	d := imgDig(1)
	e.snap(host("a"))
	e.tick()
	e.snap(host("a", ctr("web", d, "r/web", "")))
	t1 := e.clock
	e.scan(d, nil, ifnd("CVE-1", "libx", "1", "HIGH", ""))
	// Gone for an hour only (an update that recreates the container): same container.
	e.tick()
	e.snap(host("a"))
	e.tick()
	e.snap(host("a", ctr("web", d, "r/web", "")))
	e.wantSeen(t1, false)
	// Gone for days: the finding starts fresh for the new container.
	e.tick()
	e.snap(host("a"))
	e.clock = e.clock.Add(5 * 24 * time.Hour)
	e.snap(host("a", ctr("web", d, "r/web", "")))
	e.wantSeen(e.clock, false)
}

func TestContainerFirstSeenWithoutHistoryIsUnknown(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, false)
	d := imgDig(1)
	e.snap(host("a", ctr("web", d, "r/web", "")))
	e.scan(d, nil, ifnd("CVE-1", "libx", "1", "HIGH", ""))
	f, ok := e.ctrFinding()
	if !ok || f.FirstSeen != "" || f.SeenSinceStart {
		t.Fatalf("%+v %v", f, ok)
	}
}

// The first-seen sort puts container findings among the host findings by the date
// the page shows, in both directions and on every page; the stored dates follow the
// writes (a new digest, a removed container, a failed scan).
func TestFirstSeenSortMergesContainerAndHostDates(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, true)
	d1, d2 := imgDig(1), imgDig(2)
	hostFinding := func(h, id string) {
		t.Helper()
		f := Finding{Pkg: "p" + id, Installed: "1", VulnID: id, Severity: "HIGH", Status: "affected", Title: "t", AttackVector: "network", Impact: "code-exec"}
		if err := e.s.SaveScan(e.ctx, h, "in", "db", []Finding{f}); err != nil {
			t.Fatal(err)
		}
	}
	ctrs := func(n, dig string) inventory.Container {
		return ctr(n, dig, "r/"+n, "")
	}
	e.snap(host("a"), host("b"))
	e.tick()
	e.snap(host("a", ctrs("web", d1)), host("b", ctrs("api", d2)))
	e.scan(d1, nil, ifnd("CVE-1", "libx", "1", "HIGH", ""), ifnd("CVE-2", "liby", "1", "MEDIUM", "2"))
	e.tick()
	hostFinding("a", "CVE-7")
	e.tick()
	e.scan(d2, nil, ifnd("CVE-1", "libx", "1", "HIGH", ""), ifnd("CVE-3", "libz", "1", "LOW", ""))
	e.tick()
	hostFinding("b", "CVE-8")
	check := func(step string) {
		t.Helper()
		verifyAggregates(t, e.s, step)
		for _, f := range []CombinedFilter{{}, {Location: LocContainer}, {Priority: TierNow}, {Fix: FixNone}} {
			base, err := e.s.listCombinedSlow(e.ctx, AllScope, f, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			// the rows of the oracle carry no date for container findings: derive them from the history
			var keys []ctrSeenKey
			for _, l := range base.Findings {
				if l.Container != "" {
					keys = append(keys, ctrSeenKey{l.Host, l.Container, l.VulnID, l.Pkg})
				}
			}
			dates, err := e.s.containerFirstSeen(e.ctx, keys)
			if err != nil {
				t.Fatal(err)
			}
			for i, l := range base.Findings {
				if d, ok := dates[ctrSeenKey{l.Host, l.Container, l.VulnID, l.Pkg}]; ok && l.Container != "" {
					base.Findings[i].FirstSeen = seenString(d.At)
				}
			}
			for _, desc := range []bool{false, true} {
				for _, pg := range [][2]int{{0, 1 << 20}, {0, 2}, {2, 3}, {1, 100}} {
					pf := f
					pf.Sort, pf.Desc = SortSeen, desc
					got, err := e.s.ListCombinedPage(e.ctx, AllScope, pf, pg[0], pg[1])
					if err != nil {
						t.Fatal(err)
					}
					want := expectedPage(base.Findings, nil, SortSeen, desc, pg[0], pg[1])
					if fmt.Sprint(keysOf(got.Findings)) != fmt.Sprint(keysOf(want)) {
						t.Fatalf("%s: filter %+v desc %v page %v:\n got  %v\n want %v", step, f, desc, pg, keysOf(got.Findings), keysOf(want))
					}
				}
			}
		}
	}
	check("first")
	// the container web moves to the digest d2 (which has other CVEs)
	e.tick()
	e.snap(host("a", ctrs("web", d2)), host("b", ctrs("api", d2)))
	check("new digest")
	// a container is added: the findings of the digest are new for it
	e.tick()
	e.snap(host("a", ctrs("web", d2), ctrs("worker", d1)), host("b", ctrs("api", d2)))
	check("new container")
	// the scan of d1 fails: its container findings are gone
	e.tick()
	if err := e.s.SaveImageScanFailure(e.ctx, d1, e.scanRef(d1), "boom"); err != nil {
		t.Fatal(err)
	}
	check("failed scan")
	// a container goes away
	e.tick()
	e.snap(host("a", ctrs("worker", d1)), host("b", ctrs("api", d2)))
	check("container removed")
}
