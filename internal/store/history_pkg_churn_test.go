package store

import (
	"context"
	"strconv"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

// churnList is a dpkg list of n packages p0..p(n-1) at version v, plus the
// packages named extra.
func churnList(n int, v string, extra ...string) []inventory.Package {
	out := make([]inventory.Package, 0, n+len(extra))
	for i := 0; i < n; i++ {
		nm := "p" + strconv.Itoa(i)
		out = append(out, inventory.Package{Name: nm, Version: v, Arch: "amd64", SourceName: nm})
	}
	for _, nm := range extra {
		out = append(out, inventory.Package{Name: nm, Version: "1", Arch: "amd64", SourceName: nm})
	}
	return out
}

// churnReplay applies the pkg_changes rows of a host (in id order) to the
// first list and returns the result as name -> version.
func churnReplay(t *testing.T, s *Store, host string, first []inventory.Package) map[string]string {
	t.Helper()
	m := map[string]string{}
	for _, p := range first {
		m[p.Name] = p.Version
	}
	rows, err := s.db.Query(`SELECT name, old_version, new_version FROM pkg_changes
		WHERE host_id=(SELECT id FROM hist_hosts WHERE name=?) AND kind='deb' ORDER BY id`, host)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var n, ov, nv string
		if err := rows.Scan(&n, &ov, &nv); err != nil {
			t.Fatal(err)
		}
		if m[n] != ov {
			t.Fatalf("replay: %s old version %q, recorded state %q", n, ov, m[n])
		}
		if nv == "" {
			delete(m, n)
		} else {
			m[n] = nv
		}
	}
	return m
}

func churnSame(t *testing.T, got map[string]string, want []inventory.Package) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("replayed list has %d packages, want %d", len(got), len(want))
	}
	for _, p := range want {
		if got[p.Name] != p.Version {
			t.Fatalf("replayed %s=%q, want %q", p.Name, got[p.Name], p.Version)
		}
	}
}

func churnVerify(t *testing.T, s *Store) {
	t.Helper()
	bad, err := s.VerifyHistory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(bad) > 0 {
		t.Fatalf("history check: %v", bad)
	}
}

// A full dist-upgrade (3000 packages changed, 200 added, 100 removed) and a
// second big upgrade on the same day are stored completely with the default
// limits: no gap, no churn_limit event.
func TestHistoryChurnBigUpgradeStoredFully(t *testing.T) {
	t.Parallel()
	s, clock := histPkgStore(t, true)
	first := churnList(3100, "1")
	mustSnap(t, s, HostSnapshot{Name: "a", ZabbixID: "1", PackagesAt: *clock, Packages: first})
	*clock = clock.Add(time.Hour)
	var extra []string
	for i := 0; i < 200; i++ {
		extra = append(extra, "new"+strconv.Itoa(i))
	}
	up := churnList(3000, "2", extra...) // p3000..p3099 removed
	mustSnap(t, s, HostSnapshot{Name: "a", ZabbixID: "1", PackagesAt: *clock, Packages: up})
	if n := histCount(t, s, `SELECT COUNT(*) FROM pkg_changes`); n != 3300 {
		t.Fatalf("dist-upgrade: %d change rows, want 3300", n)
	}
	*clock = clock.Add(time.Hour)
	up2 := churnList(3000, "3", extra...)
	mustSnap(t, s, HostSnapshot{Name: "a", ZabbixID: "1", PackagesAt: *clock, Packages: up2})
	if n := histCount(t, s, `SELECT COUNT(*) FROM pkg_changes`); n != 6300 {
		t.Fatalf("second upgrade: %d change rows, want 6300", n)
	}
	if n := histCount(t, s, `SELECT COUNT(*) FROM host_events WHERE kind IN ('churn_limit','gap_inventory')`); n != 0 {
		t.Fatalf("%d churn or gap events on a normal patch day", n)
	}
	if n := histCount(t, s, `SELECT COUNT(*) FROM pkg_changes WHERE after_gap<>0`); n != 0 {
		t.Fatalf("%d rows marked after a gap", n)
	}
	churnSame(t, churnReplay(t, s, "a", first), up2)
	churnVerify(t, s)
}

// A diff that starts below the limit is written in full even when it passes
// the limit.
func TestHistoryChurnDiffBelowLimitWrittenFully(t *testing.T) {
	t.Parallel()
	s, clock := histPkgStore(t, true)
	s.SetHistory(HistoryOptions{Enabled: true, MaxPkgChangesPerHostDay: 100})
	mustSnap(t, s, HostSnapshot{Name: "a", ZabbixID: "1", PackagesAt: *clock, Packages: churnList(3000, "1")})
	*clock = clock.Add(time.Hour)
	mustSnap(t, s, HostSnapshot{Name: "a", ZabbixID: "1", PackagesAt: *clock, Packages: churnList(3000, "2")})
	if n := histCount(t, s, `SELECT COUNT(*) FROM pkg_changes`); n != 3000 {
		t.Fatalf("%d change rows, want 3000", n)
	}
}

// A host that flaps its whole list (A -> B -> A ...) every hour is bounded per
// day, flagged once with a churn_limit event, and the history replays to the
// exact last list after the gap closes on the next day. Another host is not
// affected.
func TestHistoryChurnFlappingHostBounded(t *testing.T) {
	t.Parallel()
	s, clock := histPkgStore(t, true)
	const n, limit = 500, 2000
	s.SetHistory(HistoryOptions{Enabled: true, MaxPkgChangesPerHostDay: limit})
	a, b := churnList(n, "1"), churnList(n, "2")
	other := HostSnapshot{Name: "calm", ZabbixID: "2", Packages: debs("x", "1")}
	snap := func(list []inventory.Package) {
		mustSnap(t, s, HostSnapshot{Name: "flap", ZabbixID: "1", PackagesAt: *clock, Packages: list}, other)
	}
	snap(a)
	cur := a
	for i := 0; i < 23; i++ { // the rest of day 1
		*clock = clock.Add(time.Hour)
		if i%2 == 0 {
			cur = b
		} else {
			cur = a
		}
		snap(cur)
	}
	day1 := histCount(t, s, `SELECT COUNT(*) FROM pkg_changes`)
	if day1 != limit { // 4 diffs of 500, then the gap
		t.Fatalf("day 1: %d change rows, want %d (without the limit: %d)", day1, limit, 23*n)
	}
	if k := histCount(t, s, `SELECT COUNT(*) FROM host_events WHERE kind='churn_limit' AND a='deb' AND b=?`, strconv.Itoa(limit)); k != 1 {
		t.Fatalf("%d churn_limit events, want 1", k)
	}
	if k := histCount(t, s, `SELECT COUNT(*) FROM host_events WHERE kind='gap_inventory' AND until_at IS NULL`); k != 1 {
		t.Fatalf("%d open gaps, want 1", k)
	}
	if k := histCount(t, s, `SELECT COUNT(*) FROM host_events`); k > 4 { // 2 baselines, gap, churn_limit
		t.Fatalf("%d host events", k)
	}
	churnVerify(t, s)
	// day 2: the first list closes the gap with the net change; then the limit applies again
	*clock = clock.Add(time.Hour)
	last := churnList(n, "3")
	snap(last)
	if k := histCount(t, s, `SELECT COUNT(*) FROM host_events WHERE kind='gap_inventory' AND until_at IS NULL`); k != 0 {
		t.Fatal("gap still open on the next day")
	}
	if k := histCount(t, s, `SELECT COUNT(*) FROM pkg_changes WHERE after_gap=1`); k != n {
		t.Fatalf("recovery diff: %d rows, want %d", k, n)
	}
	churnSame(t, churnReplay(t, s, "flap", a), last)
	if k := histCount(t, s, `SELECT COUNT(*) FROM pkg_changes WHERE host_id=(SELECT id FROM hist_hosts WHERE name='calm')`); k != 0 {
		t.Fatalf("calm host has %d change rows", k)
	}
	churnVerify(t, s)
}

// Reboot flag flips beyond the daily limit replace the last reboot event of the
// day: the row count is bounded, one churn_limit event flags it and the last
// event shows the last state.
func TestHistoryChurnRebootFlapBounded(t *testing.T) {
	t.Parallel()
	s, clock := histPkgStore(t, true)
	s.SetHistory(HistoryOptions{Enabled: true, MaxStateEventsPerHostDay: 5})
	list := debs("x", "1")
	var reb bool
	for i := 0; i < 40; i++ {
		reb = i%2 == 1
		r := reb
		mustSnap(t, s, HostSnapshot{Name: "a", ZabbixID: "1", PackagesAt: *clock, Packages: list, RebootRequired: &r})
		*clock = clock.Add(30 * time.Minute)
	}
	if n := histCount(t, s, `SELECT COUNT(*) FROM host_events WHERE kind IN ('reboot_on','reboot_off')`); n != 5 {
		t.Fatalf("%d reboot events, want 5", n)
	}
	if n := histCount(t, s, `SELECT COUNT(*) FROM host_events WHERE kind='churn_limit' AND a='state'`); n != 1 {
		t.Fatalf("%d churn_limit events, want 1", n)
	}
	var kind string
	if err := s.db.QueryRow(`SELECT kind FROM host_events WHERE kind IN ('reboot_on','reboot_off') ORDER BY at DESC, id DESC LIMIT 1`).Scan(&kind); err != nil {
		t.Fatal(err)
	}
	want := "reboot_off"
	if reb {
		want = "reboot_on"
	}
	if kind != want {
		t.Fatalf("last reboot event %s, want %s", kind, want)
	}
	churnVerify(t, s)
}
