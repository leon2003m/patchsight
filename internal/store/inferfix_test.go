package store

import (
	"context"
	"database/sql"
	"testing"

	"patchsight/internal/inventory"
)

// ubuntuLagFindings are the open findings of the production case: the Ubuntu tracker still
// lists libc6 (6 CVEs) and libdbus-1-3 (3 CVEs) as affected without a fixed version.
func ubuntuLagFindings() []Finding {
	var fs []Finding
	for _, id := range []string{"CVE-2025-0001", "CVE-2025-0002", "CVE-2025-0003", "CVE-2025-0004", "CVE-2025-0005", "CVE-2025-0006"} {
		fs = append(fs, Finding{Pkg: "libc6", Installed: "2.39-0ubuntu8.12", VulnID: id, Severity: "HIGH", Status: "affected"})
	}
	for _, id := range []string{"CVE-2025-1001", "CVE-2025-1002", "CVE-2025-1003"} {
		fs = append(fs, Finding{Pkg: "libdbus-1-3", Installed: "1.14.10-4ubuntu4.1", VulnID: id, Severity: "MEDIUM", Status: "affected"})
	}
	return fs
}

func ubuntuUpgradable(suite string) []inventory.Upgradable {
	return []inventory.Upgradable{
		{Name: "libc6", Current: "2.39-0ubuntu8.12", Candidate: "2.39-0ubuntu8.13", OriginSuite: suite},
		{Name: "libdbus-1-3", Current: "1.14.10-4ubuntu4.1", Candidate: "1.14.10-4ubuntu4.2", OriginSuite: suite},
	}
}

func hostSummary(t *testing.T, e *propEnv, name string) HostSummary {
	t.Helper()
	hs, err := e.s.ListHosts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hs {
		if h.Name == name {
			return h
		}
	}
	t.Fatalf("no host %s", name)
	return HostSummary{}
}

func findingsOf(t *testing.T, e *propEnv, host string) []Finding {
	t.Helper()
	fs, _, err := e.s.ListFindings(context.Background(), host, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func snapshotA(t *testing.T, e *propEnv, h HostSnapshot) {
	t.Helper()
	h.Name, h.ZabbixID, h.PackagesAt = "a", "1", *e.clock
	if err := e.s.ReplaceSnapshot(context.Background(), []HostSnapshot{h, {Name: "b", ZabbixID: "2"}}); err != nil {
		t.Fatal(err)
	}
}

// The exact versions of the production case: the scan comes after the inventory.
func TestInferredFixSecurityPocketScanAfterSnapshot(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	ctx := context.Background()
	snapshotA(t, e, HostSnapshot{Upgradable: ubuntuUpgradable("noble-security")})
	e.scan(t, "a", ubuntuLagFindings()...)

	for _, f := range findingsOf(t, e, "a") {
		want := "2.39-0ubuntu8.13"
		if f.Pkg == "libdbus-1-3" {
			want = "1.14.10-4ubuntu4.2"
		}
		if f.FixedVersion != want || f.FixInferred != FixInferredSecurity {
			t.Errorf("%s %s: fixed %q inferred %d, want %q security", f.Pkg, f.VulnID, f.FixedVersion, f.FixInferred, want)
		}
	}
	if h := hostSummary(t, e, "a"); h.VulnTotal != 9 || h.VulnNoFix != 0 {
		t.Errorf("counts: total %d no-fix %d, want 9 and 0", h.VulnTotal, h.VulnNoFix)
	}
	p := e.only(t)
	if len(p.Targets) != 9 {
		t.Fatalf("every inferred CVE is a proposal target: %d", len(p.Targets))
	}
	for _, tg := range p.Targets {
		if tg.FixInferred != FixInferredSecurity {
			t.Errorf("target %s %s is not marked as inferred: %+v", tg.Pkg, tg.VulnID, tg)
		}
	}
	// the host has the candidate list: HostApt still offers the versions
	if a, err := e.s.HostApt(ctx, "a"); err != nil || a.Candidates["libc6"] != "2.39-0ubuntu8.13" {
		t.Errorf("candidates: %+v %v", a, err)
	}
}

// The inventory comes after the scan (the usual refresh order): the findings are updated in place.
func TestInferredFixSnapshotAfterScanAndCandidateGone(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	e.scan(t, "a", ubuntuLagFindings()...)
	if h := hostSummary(t, e, "a"); h.VulnNoFix != 9 {
		t.Fatalf("before the candidate exists all 9 are no-fix: %d", h.VulnNoFix)
	}
	if ps, _ := e.s.ListProposals(context.Background(), 10); len(ps) != 0 {
		t.Fatalf("no proposal without a fix: %+v", ps)
	}
	snapshotA(t, e, HostSnapshot{Upgradable: ubuntuUpgradable("noble-security")})
	if h := hostSummary(t, e, "a"); h.VulnNoFix != 0 || h.VulnTotal != 9 {
		t.Errorf("after the snapshot: total %d no-fix %d", h.VulnTotal, h.VulnNoFix)
	}
	// the next SyncProposals (the scanner runs it after every refresh) creates the proposal
	if err := e.s.SyncProposals(context.Background(), "a", e.at()); err != nil {
		t.Fatal(err)
	}
	if p := e.only(t); len(p.Targets) != 9 {
		t.Errorf("targets: %d", len(p.Targets))
	}
	// the update was installed: no candidate any more, the inferred fix goes away
	snapshotA(t, e, HostSnapshot{})
	for _, f := range findingsOf(t, e, "a") {
		if f.FixedVersion != "" || f.FixInferred != FixScanner {
			t.Errorf("inferred fix must go with the candidate: %+v", f)
		}
	}
	if h := hostSummary(t, e, "a"); h.VulnNoFix != 9 {
		t.Errorf("no-fix again: %d", h.VulnNoFix)
	}
}

// An old agent has no origin: the candidate is flagged, but not as a security update.
func TestInferredFixUnknownOriginIsNotSecurity(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	snapshotA(t, e, HostSnapshot{Upgradable: ubuntuUpgradable("")})
	e.scan(t, "a", ubuntuLagFindings()...)
	for _, f := range findingsOf(t, e, "a") {
		if f.FixedVersion == "" || f.FixInferred != FixInferredUpdate {
			t.Errorf("%+v", f)
		}
	}
	if FixInferredText(FixInferredUpdate) == FixInferredText(FixInferredSecurity) {
		t.Error("the two levels need different labels")
	}
	// a plain -updates pocket is not a security source either
	snapshotA(t, e, HostSnapshot{Upgradable: ubuntuUpgradable("noble-updates")})
	if f := findingsOf(t, e, "a")[0]; f.FixInferred != FixInferredUpdate {
		t.Errorf("noble-updates: %+v", f)
	}
}

// Scanner data is never overwritten, and only "affected" findings get an inferred fix.
func TestInferredFixKeepsScannerData(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	snapshotA(t, e, HostSnapshot{Upgradable: ubuntuUpgradable("noble-security")})
	e.scan(t, "a",
		Finding{Pkg: "libc6", Installed: "2.39-0ubuntu8.12", VulnID: "CVE-A", Severity: "HIGH", Status: "affected", FixedVersion: "2.39-0ubuntu8.11"},
		Finding{Pkg: "libc6", Installed: "2.39-0ubuntu8.12", VulnID: "CVE-B", Severity: "HIGH", Status: "will_not_fix"},
		Finding{Pkg: "libc6", Installed: "2.39-0ubuntu8.12", VulnID: "CVE-C", Severity: "HIGH", Status: "affected"},
		// the candidate is not newer than the installed version
		Finding{Pkg: "libdbus-1-3", Installed: "1.14.10-4ubuntu4.2", VulnID: "CVE-D", Severity: "LOW", Status: "affected"},
	)
	got := map[string]Finding{}
	for _, f := range findingsOf(t, e, "a") {
		got[f.VulnID] = f
	}
	if f := got["CVE-A"]; f.FixedVersion != "2.39-0ubuntu8.11" || f.FixInferred != FixScanner {
		t.Errorf("scanner fix overwritten: %+v", f)
	}
	if f := got["CVE-B"]; f.FixedVersion != "" || f.FixInferred != FixScanner {
		t.Errorf("will_not_fix must stay without a fix: %+v", f)
	}
	if f := got["CVE-C"]; f.FixedVersion != "2.39-0ubuntu8.13" || f.FixInferred != FixInferredSecurity {
		t.Errorf("CVE-C: %+v", f)
	}
	if f := got["CVE-D"]; f.FixedVersion != "" {
		t.Errorf("an older candidate is no fix: %+v", f)
	}
}

// A host whose upgradable item is stale keeps its last result and gets no new inference.
func TestInferredFixStaleItemIsUnknown(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	snapshotA(t, e, HostSnapshot{Upgradable: ubuntuUpgradable("noble-security")})
	e.scan(t, "a", ubuntuLagFindings()...)
	snapshotA(t, e, HostSnapshot{Stale: []string{keyUpgradable}, Upgradable: ubuntuUpgradable("noble-security")})
	if h := hostSummary(t, e, "a"); h.VulnNoFix != 0 {
		t.Errorf("a stale list keeps the last result: no-fix %d", h.VulnNoFix)
	}
	// a rescan of a host with a stale list does not infer anything
	e.scan(t, "a", ubuntuLagFindings()...)
	if h := hostSummary(t, e, "a"); h.VulnNoFix != 9 {
		t.Errorf("no inference from a stale list: no-fix %d", h.VulnNoFix)
	}
}

func TestIsSecuritySuite(t *testing.T) {
	t.Parallel()
	for s, want := range map[string]bool{
		"noble-security": true, "trixie-security": true, "bookworm-security/updates": true, "stable-security": true,
		"Ubuntu:24.04/noble-security": true, "": false, "noble-updates": false, "noble": false, "stable": false,
	} {
		if IsSecuritySuite(s) != want {
			t.Errorf("%q: want %v", s, want)
		}
	}
}

// The history records when a fix was inferred, marks it, and withdraws it with the inference.
func TestInferredFixHistoryFixAt(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	ctx := context.Background()
	e.s.SetHistory(HistoryOptions{Enabled: true})
	snapshotA(t, e, HostSnapshot{})
	e.scan(t, "a", ubuntuLagFindings()...)
	snapshotA(t, e, HostSnapshot{Upgradable: ubuntuUpgradable("noble-security")})

	life := func() (fixAt *int64, flags int, fixed string) {
		t.Helper()
		var fa sql.NullInt64
		err := e.s.db.QueryRowContext(ctx, `SELECT l.fix_at, l.flags, l.fixed_version FROM finding_life l JOIN hist_hosts h ON h.id=l.host_id
 WHERE h.name='a' AND l.vuln_id='CVE-2025-0001' AND l.closed_at IS NULL`).Scan(&fa, &flags, &fixed)
		if err != nil {
			t.Fatal(err)
		}
		return nullPtr(fa), flags, fixed
	}
	fa, flags, fixed := life()
	if fa == nil || flags&lifeFlagFixInferred == 0 || fixed != "2.39-0ubuntu8.13" {
		t.Fatalf("inferred fix not recorded: fix_at %v flags %d fixed %q", fa, flags, fixed)
	}
	a, err := e.s.HistoryHostCVE(ctx, Scope{All: true}, "a", "CVE-2025-0001")
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Lives) != 1 || a.Lives[0].FixAt == nil || !a.Lives[0].FixInferred || *a.Lives[0].FixAt != *fa {
		t.Errorf("read model: %+v", a.Lives)
	}
	// the time stays while the fix stays inferred
	snapshotA(t, e, HostSnapshot{Upgradable: ubuntuUpgradable("noble-security")})
	if fa2, _, _ := life(); fa2 == nil || *fa2 != *fa {
		t.Errorf("fix_at moved: %v -> %v", fa, fa2)
	}
	// the candidate goes: the inferred fix time goes too
	snapshotA(t, e, HostSnapshot{})
	if fa3, flags3, fixed3 := life(); fa3 != nil || flags3&lifeFlagFixInferred != 0 || fixed3 != "" {
		t.Errorf("inferred fix_at not withdrawn: %v %d %q", fa3, flags3, fixed3)
	}
}
