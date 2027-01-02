package store

import (
	"context"
	"strings"
	"testing"

	"patchsight/internal/inventory"
)

type staleEnv struct {
	s    *Store
	ctx  context.Context
	d1   string
	d2   string
	snap func(known bool, ctrs ...inventory.Container) []HostSnapshot
}

func newStaleEnv(t *testing.T) *staleEnv {
	t.Helper()
	s := open(t)
	s.SetHistory(HistoryOptions{Enabled: true})
	e := &staleEnv{s: s, ctx: context.Background(), d1: "sha256:" + strings.Repeat("1", 64), d2: "sha256:" + strings.Repeat("2", 64)}
	e.snap = func(known bool, ctrs ...inventory.Container) []HostSnapshot {
		return []HostSnapshot{
			{Name: "web-01", ZabbixID: "1", ContainersKnown: known, Containers: ctrs},
			{Name: "web-02", ZabbixID: "2", ContainersKnown: true},
		}
	}
	return e
}

func (e *staleEnv) ctr(d string) inventory.Container {
	return inventory.Container{Name: "app", ImageRef: "reg/app:1", ImageDigest: d, State: "running", ScanRef: "reg/app@" + d}
}

func (e *staleEnv) scan(t *testing.T, d string, n int) {
	t.Helper()
	var fs []Finding
	for i := 0; i < n; i++ {
		fs = append(fs, Finding{Pkg: "p", Installed: "1", VulnID: "CVE-2026-" + string(rune('A'+i)), Severity: "HIGH", Status: "affected", FixedVersion: "2"})
	}
	if err := e.s.SaveImageScan(e.ctx, d, "reg/app@"+d, "db", 0, fs); err != nil {
		t.Fatal(err)
	}
}

func (e *staleEnv) imageFindings(t *testing.T) (int, int, string) {
	t.Helper()
	p, err := e.s.HostsPageScoped(e.ctx, AllScope)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range p.Hosts {
		if h.Name == "web-01" {
			return h.ImageFindings, h.StaleContainers, h.ContainersStaleSince
		}
	}
	t.Fatal("no host web-01")
	return 0, 0, ""
}

func (e *staleEnv) one(t *testing.T, q string, args ...any) int {
	t.Helper()
	var n int
	if err := e.s.db.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A container list that is not reported keeps the last known containers and their findings in
// every count, marked; nothing is closed in the history; the list coming back unchanged clears the mark.
func TestContainerListUnknownThenBackUnchanged(t *testing.T) {
	t.Parallel()
	e := newStaleEnv(t)
	if err := e.s.ReplaceSnapshot(e.ctx, e.snap(true, e.ctr(e.d1))); err != nil {
		t.Fatal(err)
	}
	e.scan(t, e.d1, 3)
	if n, st, _ := e.imageFindings(t); n != 3 || st != 0 {
		t.Fatalf("before: %d findings, %d stale", n, st)
	}
	activity := e.one(t, `SELECT COALESCE(SUM(deploys),0) FROM daily_host_activity`)
	for i := 0; i < 2; i++ { // two refreshes while the list is missing: the mark keeps its first time
		if err := e.s.ReplaceSnapshot(e.ctx, e.snap(false)); err != nil {
			t.Fatal(err)
		}
	}
	n, st, since := e.imageFindings(t)
	if n != 3 || st != 1 || since == "" {
		t.Fatalf("list unknown: %d findings (want 3), %d stale containers (want 1), since %q", n, st, since)
	}
	if h, _, err := e.s.StaleContainerHosts(e.ctx); err != nil || h != 1 {
		t.Errorf("stale hosts %d %v", h, err)
	}
	if got := e.one(t, `SELECT COUNT(*) FROM hosts WHERE name='web-01' AND docker_state='unknown'`); got != 1 {
		t.Error("the coverage state of the host must stay unknown")
	}
	if got := e.one(t, `SELECT COUNT(*) FROM container_deploy WHERE to_at IS NULL`); got != 1 {
		t.Errorf("open deployments %d, want 1 (a missing list closes nothing)", got)
	}
	if got := e.one(t, `SELECT COUNT(*) FROM image_life WHERE closed_at IS NOT NULL`); got != 0 {
		t.Errorf("%d finding lives closed by a missing list", got)
	}
	if bad, err := e.s.VerifyHistory(e.ctx); err != nil || len(bad) != 0 {
		t.Errorf("verify history: %v %v", bad, err)
	}
	if err := e.s.ReplaceSnapshot(e.ctx, e.snap(true, e.ctr(e.d1))); err != nil {
		t.Fatal(err)
	}
	if n, st, _ := e.imageFindings(t); n != 3 || st != 0 {
		t.Fatalf("back unchanged: %d findings, %d stale", n, st)
	}
	if got := e.one(t, `SELECT COALESCE(SUM(deploys),0) FROM daily_host_activity`); got != activity {
		t.Errorf("deploy events %d, was %d: an unchanged list is no deployment", got, activity)
	}
	if h, _, _ := e.s.StaleContainerHosts(e.ctx); h != 0 {
		t.Errorf("stale hosts %d after the list came back", h)
	}
}

// The list comes back with another image: the real state replaces the last known one.
func TestContainerListUnknownThenBackChanged(t *testing.T) {
	t.Parallel()
	e := newStaleEnv(t)
	if err := e.s.ReplaceSnapshot(e.ctx, e.snap(true, e.ctr(e.d1))); err != nil {
		t.Fatal(err)
	}
	e.scan(t, e.d1, 3)
	e.scan(t, e.d2, 1)
	if err := e.s.ReplaceSnapshot(e.ctx, e.snap(false)); err != nil {
		t.Fatal(err)
	}
	if err := e.s.ReplaceSnapshot(e.ctx, e.snap(true, e.ctr(e.d2))); err != nil {
		t.Fatal(err)
	}
	if n, st, _ := e.imageFindings(t); n != 1 || st != 0 {
		t.Fatalf("changed: %d findings (want 1), %d stale", n, st)
	}
	if got := e.one(t, `SELECT COUNT(*) FROM container_deploy WHERE to_at IS NULL`); got != 1 {
		t.Errorf("open deployments %d, want 1", got)
	}
	if got := e.one(t, `SELECT COUNT(*) FROM container_deploy WHERE to_at IS NOT NULL`); got != 1 {
		t.Errorf("closed deployments %d, want the old image's one", got)
	}
}

// The host leaves the inventory while its list is missing: its last known containers go with it.
func TestContainerListUnknownThenHostRetired(t *testing.T) {
	t.Parallel()
	e := newStaleEnv(t)
	if err := e.s.ReplaceSnapshot(e.ctx, e.snap(true, e.ctr(e.d1))); err != nil {
		t.Fatal(err)
	}
	e.scan(t, e.d1, 2)
	if err := e.s.ReplaceSnapshot(e.ctx, e.snap(false)); err != nil {
		t.Fatal(err)
	}
	if err := e.s.ReplaceSnapshot(e.ctx, []HostSnapshot{{Name: "web-02", ZabbixID: "2", ContainersKnown: true}}); err != nil {
		t.Fatal(err)
	}
	if got := e.one(t, `SELECT COUNT(*) FROM containers`); got != 0 {
		t.Errorf("%d containers of a retired host", got)
	}
	if h, _, _ := e.s.StaleContainerHosts(e.ctx); h != 0 {
		t.Errorf("stale hosts %d", h)
	}
	if bad, err := e.s.VerifyHistory(e.ctx); err != nil || len(bad) != 0 {
		t.Errorf("verify history: %v %v", bad, err)
	}
}

// A host that never had a list has nothing to keep.
func TestContainerListNeverKnown(t *testing.T) {
	t.Parallel()
	e := newStaleEnv(t)
	if err := e.s.ReplaceSnapshot(e.ctx, e.snap(false)); err != nil {
		t.Fatal(err)
	}
	if got := e.one(t, `SELECT COUNT(*) FROM containers`); got != 0 {
		t.Errorf("%d containers invented", got)
	}
}

// A new Zabbix host under the name of the old one is another machine: it gets none of its containers.
func TestContainerListNotInheritedOnNameReuse(t *testing.T) {
	t.Parallel()
	e := newStaleEnv(t)
	if err := e.s.ReplaceSnapshot(e.ctx, e.snap(true, e.ctr(e.d1))); err != nil {
		t.Fatal(err)
	}
	e.scan(t, e.d1, 3)
	next := e.snap(false)
	next[0].ZabbixID = "9"
	if err := e.s.ReplaceSnapshot(e.ctx, next); err != nil {
		t.Fatal(err)
	}
	if n, st, _ := e.imageFindings(t); n != 0 || st != 0 {
		t.Errorf("new host: %d findings, %d stale containers of the old one", n, st)
	}
}

// A renamed host (same Zabbix id) keeps its containers while the list is missing.
func TestContainerListKeptOnRename(t *testing.T) {
	t.Parallel()
	e := newStaleEnv(t)
	if err := e.s.ReplaceSnapshot(e.ctx, e.snap(true, e.ctr(e.d1))); err != nil {
		t.Fatal(err)
	}
	e.scan(t, e.d1, 3)
	next := e.snap(false)
	next[0].Name = "web-new"
	if err := e.s.ReplaceSnapshot(e.ctx, next); err != nil {
		t.Fatal(err)
	}
	if got := e.one(t, `SELECT COUNT(*) FROM containers WHERE host='web-new' AND stale_since<>''`); got != 1 {
		t.Errorf("%d stale containers on the renamed host, want 1", got)
	}
	if got := e.one(t, `SELECT COUNT(*) FROM image_life WHERE closed_at IS NOT NULL`); got != 0 {
		t.Errorf("%d finding lives closed by a rename", got)
	}
}
