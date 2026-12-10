package store

import (
	"context"
	"strings"
	"testing"

	"patchsight/internal/inventory"
)

func sysContHosts(t *testing.T, s *Store, names ...string) {
	t.Helper()
	ctx := context.Background()
	k := inventory.Package{Name: "linux-image-6.8.0-1-generic", Version: "6.8.0-1.1", Arch: "amd64", SourceName: "linux", SourceVersion: "6.8.0-1.1"}
	c := inventory.Package{Name: "curl", Version: "1", Arch: "amd64", SourceName: "curl", SourceVersion: "1"}
	kf := Finding{Pkg: k.Name, Installed: k.Version, VulnID: "CVE-2026-K1", Severity: "HIGH", Status: "fixed", FixedVersion: "6.8.0-2.2", SourceName: "linux", SourceVersion: k.Version}
	cf := Finding{Pkg: "curl", Installed: "1", VulnID: "CVE-2026-C1", Severity: "HIGH", Status: "fixed", FixedVersion: "2", SourceName: "curl", SourceVersion: "1"}
	var snap []HostSnapshot
	for i, n := range names {
		pk := []inventory.Package{k}
		if n != "ct-only" {
			pk = append(pk, c)
		}
		snap = append(snap, HostSnapshot{Name: n, ZabbixID: string(rune('1' + i)), VirtContainer: "none", Packages: pk})
	}
	if err := s.ReplaceSnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		fs := []Finding{kf}
		if n != "ct-only" {
			fs = append(fs, cf)
		}
		if err := s.SaveScan(ctx, n, "h", "d", fs); err != nil {
			t.Fatal(err)
		}
		if err := s.SyncProposals(ctx, n, ""); err != nil {
			t.Fatal(err)
		}
	}
}

// Open proposals of system containers written before the rule "kernel packages have no
// effect in a container": one with only kernel targets is superseded, a mixed one loses
// the kernel targets. Both get an event that says why, and the repair runs once.
func TestEnsureSystemContainerProposals(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	sysContHosts(t, s, "ct-only", "ct-mixed", "plain")
	for _, h := range []string{"ct-only", "ct-mixed"} {
		if _, err := s.db.Exec(`UPDATE hosts SET virt_container='lxc' WHERE name=?`, h); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.db.Exec(`UPDATE summary_state SET v='stale' WHERE k='proposals_syscont'`); err != nil {
		t.Fatal(err)
	}
	if err := s.ensureSystemContainerProposals(ctx); err != nil {
		t.Fatal(err)
	}
	state := func(host string) (string, string, string) {
		var st, tg, ev string
		if err := s.db.QueryRow(`SELECT state, targets, COALESCE((SELECT detail FROM proposal_events e WHERE e.proposal_id=p.id ORDER BY e.id DESC LIMIT 1),'') FROM proposals p WHERE host=? ORDER BY id DESC LIMIT 1`, host).Scan(&st, &tg, &ev); err != nil {
			t.Fatal(err)
		}
		return st, tg, ev
	}
	if st, _, ev := state("ct-only"); st != StateSuperseded || !strings.Contains(ev, "no effect") {
		t.Errorf("only kernel targets: state %s, event %q", st, ev)
	}
	st, tg, ev := state("ct-mixed")
	if st != StateOpen || strings.Contains(tg, "linux-image") || !strings.Contains(tg, "curl") || !strings.Contains(ev, "removed from the targets") {
		t.Errorf("mixed: state %s, targets %s, event %q", st, tg, ev)
	}
	if st, tg, _ := state("plain"); st != StateOpen || !strings.Contains(tg, "linux-image") {
		t.Errorf("a host that is not a system container keeps its kernel targets: %s %s", st, tg)
	}
	var v string
	if err := s.db.QueryRow(`SELECT v FROM summary_state WHERE k='proposals_syscont'`).Scan(&v); err != nil || v != "ok" {
		t.Errorf("repair not marked done: %q %v", v, err)
	}
}

// The migration records the counting rule changes that the charts mark.
func TestHistoryRuleDaysSeeded(t *testing.T) {
	t.Parallel()
	s := open(t)
	ds, err := s.HistoryRuleDays(context.Background())
	if err != nil || len(ds) < 2 {
		t.Fatalf("rule days %v %v", ds, err)
	}
	if ds[0].Day != histDay(s.histNow()) && ds[0].Day != histDay(s.histNow())-1 {
		t.Errorf("rule day %d is not today", ds[0].Day)
	}
}
