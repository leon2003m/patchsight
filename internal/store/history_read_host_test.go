package store

import (
	"errors"
	"fmt"
	"sort"
	"testing"
	"time"
)

// hostCVEEnv builds the five Host x CVE situations with the real capture.
func (e *lifeEnv) change(host, name, oldV, newV string, from, to time.Time, approval int64) int64 {
	e.t.Helper()
	res, err := e.s.db.Exec(`INSERT INTO pkg_changes(host_id,kind,name,arch,source_name,old_version,new_version,observed_at,window_from,window_to,approval_id,link)
 VALUES (?, 'deb', ?, 'amd64', ?, ?, ?, ?, ?, ?, ?, ?)`, e.hostID(host), name, "src-"+name, oldV, newV, to.Unix(), from.Unix(), to.Unix(), approval, min(approval, 1))
	if err != nil {
		e.t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	return id
}

func TestHistoryHostCVEAnswers(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t, "fixrun", "outside", "open", "gap", "fresh", "other")
	ctx := e.ctx
	if _, err := e.s.db.Exec(`INSERT INTO approvals(id,host,template,params,requested_by,created_at,status,task_id) VALUES (5,'fixrun','os_update','{}','u',?, 'started', 77)`,
		e.clock.UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	// everybody except "fresh" gets a first good scan; fresh has none
	for _, h := range []string{"fixrun", "outside", "open", "gap", "other"} {
		e.scan(h, true, nil, lf(h, "CVE-1", "libssl3", "1.0"))
	}
	e.scan("gap", true, nil) // gap: CVE-1 closes? no: db_change; we want "never had it" below, so use another CVE
	e.advance(time.Hour)
	scan1 := e.clock
	// fixrun: updated by an approved run; outside: updated by hand
	cFix := e.change("fixrun", "libssl3", "1.0", "1.1", scan1.Add(-50*time.Minute), scan1.Add(-10*time.Minute), 5)
	cOut := e.change("outside", "libssl3", "1.0", "1.1", scan1.Add(-50*time.Minute), scan1.Add(-10*time.Minute), 0)
	e.scan("fixrun", true, nil)
	e.scan("outside", true, nil)
	e.scan("open", true, nil, lf("open", "CVE-1", "libssl3", "1.0"))
	// gap host: no finding of CVE-9 and an inventory gap now
	if _, err := e.s.db.Exec(`INSERT INTO host_events(host_id,at,kind,a,b) VALUES (?,?, 'gap_inventory','deb','')`, e.hostID("gap"), e.clock.Unix()); err != nil {
		t.Fatal(err)
	}

	t.Run("fixed by a PatchSight run", func(t *testing.T) {
		a, err := e.s.HistoryHostCVE(ctx, AllScope, "fixrun", "CVE-1")
		if err != nil {
			t.Fatal(err)
		}
		if a.Verdict != HistVerdictFixed || len(a.Lives) != 1 {
			t.Fatalf("%+v", a)
		}
		c := a.Lives[0].Change
		if c == nil || c.ID != cFix || c.Name != "libssl3" || c.Old != "1.0" || c.New != "1.1" || c.TaskID != 77 || c.ApprovalID != 5 ||
			c.WindowFrom != scan1.Add(-50*time.Minute).Unix() || c.WindowTo != scan1.Add(-10*time.Minute).Unix() {
			t.Fatalf("change %+v", c)
		}
		if a.Lives[0].ClosedAt == nil || *a.Lives[0].ClosedAt != e.clock.Unix() {
			t.Fatalf("closed %+v", a.Lives[0])
		}
	})
	t.Run("fixed outside PatchSight", func(t *testing.T) {
		a, err := e.s.HistoryHostCVE(ctx, AllScope, "outside", "CVE-1")
		if err != nil {
			t.Fatal(err)
		}
		c := a.Lives[0].Change
		if a.Verdict != HistVerdictFixed || c == nil || c.ID != cOut || c.ApprovalID != 0 || c.TaskID != 0 {
			t.Fatalf("%+v %+v", a, c)
		}
	})
	t.Run("still open", func(t *testing.T) {
		a, err := e.s.HistoryHostCVE(ctx, AllScope, "open", "CVE-1")
		if err != nil || a.Verdict != HistVerdictOpen || a.Lives[0].ClosedAt != nil {
			t.Fatalf("%+v %v", a, err)
		}
	})
	t.Run("unknown because of a gap", func(t *testing.T) {
		a, err := e.s.HistoryHostCVE(ctx, AllScope, "gap", "CVE-9")
		if err != nil || a.Verdict != HistVerdictUnknown || a.Gap != HistGapInventory {
			t.Fatalf("%+v %v", a, err)
		}
		// a closed life on the same host does not turn the gap into "clean"
		a, err = e.s.HistoryHostCVE(ctx, AllScope, "gap", "CVE-1")
		if err != nil || a.Gap != HistGapInventory || a.Verdict == HistVerdictNotSeen {
			t.Fatalf("closed life, gap: %+v %v", a, err)
		}
	})
	t.Run("before the first scan", func(t *testing.T) {
		a, err := e.s.HistoryHostCVE(ctx, AllScope, "fresh", "CVE-1")
		if err != nil || a.Verdict != HistVerdictUnknown || a.Gap != HistGapUnscanned {
			t.Fatalf("%+v %v", a, err)
		}
	})
	t.Run("scanned and never seen is not unknown", func(t *testing.T) {
		a, err := e.s.HistoryHostCVE(ctx, AllScope, "open", "CVE-404")
		if err != nil || a.Verdict != HistVerdictNotSeen {
			t.Fatalf("%+v %v", a, err)
		}
	})
	t.Run("a host that went missing proves no fix", func(t *testing.T) {
		if _, err := e.s.db.Exec(`UPDATE finding_life SET closed_at=?, reason=4 WHERE host_id=? AND vuln_id='CVE-1'`, e.clock.Unix(), e.hostID("other")); err != nil {
			t.Fatal(err)
		}
		a, err := e.s.HistoryHostCVE(ctx, AllScope, "other", "CVE-1")
		if err != nil || a.Verdict != HistVerdictUnknown {
			t.Fatalf("%+v %v", a, err)
		}
	})
	t.Run("scope", func(t *testing.T) {
		if _, err := e.s.HistoryHostCVE(ctx, TenantScope("nobody"), "fixrun", "CVE-1"); !errors.Is(err, ErrHostNotVisible) {
			t.Fatalf("tenant scope: %v", err)
		}
		if _, err := e.s.HistoryHostCVE(ctx, Scope{}, "fixrun", "CVE-1"); !errors.Is(err, ErrHostNotVisible) {
			t.Fatalf("empty scope: %v", err)
		}
		if _, err := e.s.HistoryHostCVE(ctx, AllScope, "nosuch", "CVE-1"); !errors.Is(err, ErrHostNotVisible) {
			t.Fatalf("unknown host: %v", err)
		}
	})
}

// A fixed life of a backfilled row keeps its label and the lists agree with the data.
func TestHistoryHostLists(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t, "h1", "h2")
	ctx := e.ctx
	base := e.clock
	for i := 0; i < 7; i++ {
		to := base.Add(time.Duration(i+1) * time.Hour)
		e.change("h1", fmt.Sprintf("pkg%d", 6-i), "1", "2", to.Add(-time.Hour), to, 0)
	}
	e.change("h2", "h2only", "1", "2", base, base.Add(time.Hour), 0)
	e.scan("h1", true, nil, lf("h1", "CVE-1", "a", "1"), lf("h1", "CVE-2", "b", "1"))
	e.advance(time.Hour)
	e.scan("h1", true, nil, lf("h1", "CVE-2", "b", "1"))
	if _, err := e.s.db.Exec(`UPDATE finding_life SET flags=flags|1 WHERE host_id=? AND vuln_id='CVE-2'`, e.hostID("h1")); err != nil {
		t.Fatal(err)
	}
	from, to := base.Add(-24*time.Hour), base.Add(48*time.Hour)

	pk, err := e.s.HistoryPkgChanges(ctx, AllScope, "h1", from, to, HistList{Limit: 3})
	if err != nil || pk.Total != 7 || len(pk.Rows) != 3 || pk.Rows[0].Name != "pkg0" {
		t.Fatalf("%+v %v", pk, err)
	}
	for _, key := range []string{HistSortWhen, HistSortPkg, HistSortKind, HistSortChange, HistSortWindow, HistSortFixed, HistSortRun, HistSortNotes, "bogus"} {
		for _, desc := range []bool{false, true} {
			p, err := e.s.HistoryPkgChanges(ctx, AllScope, "h1", from, to, HistList{Sort: key, Desc: desc, Limit: 100})
			if err != nil || len(p.Rows) != 7 {
				t.Fatalf("%s desc=%v: %v %d", key, desc, err, len(p.Rows))
			}
		}
	}
	asc, _ := e.s.HistoryPkgChanges(ctx, AllScope, "h1", from, to, HistList{Sort: HistSortPkg, Limit: 100})
	if !sort.SliceIsSorted(asc.Rows, func(i, j int) bool { return asc.Rows[i].Name < asc.Rows[j].Name }) {
		t.Errorf("pkg sort: %+v", asc.Rows)
	}
	// page 2 continues page 1
	p2, _ := e.s.HistoryPkgChanges(ctx, AllScope, "h1", from, to, HistList{Limit: 3, Offset: 3})
	if len(p2.Rows) != 3 || p2.Rows[0].Name != "pkg3" {
		t.Errorf("page 2: %+v", p2.Rows)
	}
	// the range cuts
	cut, _ := e.s.HistoryPkgChanges(ctx, AllScope, "h1", base, base.Add(3*time.Hour), HistList{Limit: 100})
	if cut.Total != 2 { // observed at +1h and +2h; the end is exclusive
		t.Errorf("range total %d", cut.Total)
	}

	fd, err := e.s.HistoryFindings(ctx, AllScope, "h1", from, to, HistList{Limit: 100})
	if err != nil || fd.Total != 3 { // CVE-1 and CVE-2 opened, CVE-1 closed
		t.Fatalf("%+v %v", fd, err)
	}
	closed, backfilled := 0, 0
	for _, r := range fd.Rows {
		if r.Closed {
			closed++
		}
		if r.Backfilled {
			backfilled++
		}
	}
	if closed != 1 || backfilled != 2 && backfilled != 1 {
		t.Errorf("closed %d backfilled %d", closed, backfilled)
	}
	for _, key := range []string{HistSortWhen, HistSortEvent, HistSortCVE, HistSortPkg, HistSortInst, HistSortFixedIn, HistSortOutcome, HistSortBy} {
		for _, desc := range []bool{false, true} {
			if p, err := e.s.HistoryFindings(ctx, AllScope, "h1", from, to, HistList{Sort: key, Desc: desc, Limit: 2}); err != nil || len(p.Rows) != 2 || p.Total != 3 {
				t.Fatalf("%s: %v %+v", key, err, p)
			}
		}
	}

	if _, err := e.s.db.Exec(`INSERT INTO host_events(host_id,at,until_at,kind,a,b) VALUES (?,?,?,'gap_inventory','deb','')`, e.hostID("h1"), base.Add(-72*time.Hour).Unix(), base.Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	ev, err := e.s.HistoryEvents(ctx, AllScope, "h1", from, to, HistList{Limit: 100})
	if err != nil || ev.Total < 2 { // the baseline event and the gap that began before the range but overlaps it
		t.Fatalf("%+v %v", ev, err)
	}
	for _, key := range []string{HistSortWhen, HistSortKind, HistSortSubject, HistSortDetail} {
		for _, desc := range []bool{false, true} {
			if p, err := e.s.HistoryEvents(ctx, AllScope, "h1", from, to, HistList{Sort: key, Desc: desc, Limit: 100}); err != nil || p.Total != ev.Total {
				t.Fatalf("%s: %v", key, err)
			}
		}
	}
	// scope: another tenant's host is not visible, from any function
	for _, f := range []func() error{
		func() error {
			_, err := e.s.HistoryPkgChanges(ctx, TenantScope("x"), "h1", from, to, HistList{})
			return err
		},
		func() error {
			_, err := e.s.HistoryFindings(ctx, TenantScope("x"), "h1", from, to, HistList{})
			return err
		},
		func() error {
			_, err := e.s.HistoryEvents(ctx, TenantScope("x"), "h1", from, to, HistList{})
			return err
		},
		func() error { _, err := e.s.HistoryHostInfo(ctx, TenantScope("x"), "h1"); return err },
	} {
		if err := f(); !errors.Is(err, ErrHostNotVisible) {
			t.Errorf("scope leak: %v", err)
		}
	}
}
