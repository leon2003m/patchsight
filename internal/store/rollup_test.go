package store

import (
	"context"
	"reflect"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

// verifyRollups fails if a stored rollup differs from a recomputation from the
// rows, and (more strongly) if the pages read from the rollup differ from what
// they show with the rollup rows gone (every number computed on the spot).
func verifyRollups(t *testing.T, s *Store, step string) {
	t.Helper()
	ctx := context.Background()
	bad, err := s.VerifyRollups(ctx)
	if err != nil {
		t.Fatalf("%s: %v", step, err)
	}
	if len(bad) > 0 {
		t.Fatalf("%s: rollup differs from the rows for %v", step, bad)
	}
	hosts, _ := s.ListHosts(ctx)
	status, _ := s.HostStatus(ctx)
	ov, _ := s.OverviewScoped(ctx, AllScope)
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM host_rollup`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if want, _ := s.ListHosts(ctx); n != len(want) {
		t.Fatalf("%s: %d rollup rows for %d hosts", step, n, len(want))
	}
	rows, err := s.db.QueryContext(ctx, `SELECT host, body, valid_until, sig, inv_hash FROM host_rollup`)
	if err != nil {
		t.Fatal(err)
	}
	type row struct{ host, body, until, sig, hash string }
	var saved []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.host, &r.body, &r.until, &r.sig, &r.hash); err != nil {
			t.Fatal(err)
		}
		saved = append(saved, r)
	}
	_ = rows.Close()
	if _, err := s.db.ExecContext(ctx, `DELETE FROM host_rollup`); err != nil {
		t.Fatal(err)
	}
	hosts2, _ := s.ListHosts(ctx)
	status2, _ := s.HostStatus(ctx)
	ov2, _ := s.OverviewScoped(ctx, AllScope)
	for _, r := range saved { // put the rows back for the next step
		if _, err := s.db.ExecContext(ctx, `INSERT INTO host_rollup(host, body, valid_until, sig, inv_hash) VALUES (?,?,?,?,?)`, r.host, r.body, r.until, r.sig, r.hash); err != nil {
			t.Fatal(err)
		}
	}
	if !reflect.DeepEqual(hosts, hosts2) {
		t.Errorf("%s: host list differs\nrollup: %+v\nlive:   %+v", step, hosts, hosts2)
	}
	if !reflect.DeepEqual(status, status2) {
		t.Errorf("%s: host status differs\nrollup: %+v\nlive:   %+v", step, status, status2)
	}
	if ov != ov2 {
		t.Errorf("%s: overview differs\nrollup: %+v\nlive:   %+v", step, ov, ov2)
	}
}

func codeExec(id, sev, fixed string, remote bool) Finding {
	f := Finding{Pkg: "libx", Installed: "1", VulnID: id, Severity: sev, FixedVersion: fixed, Status: "affected",
		AttackVector: "network", PrivRequired: "none", UserInteraction: "none", Impact: "code-exec"}
	if remote {
		f.RemoteUnauth = true
	}
	return f
}

// TestHostRollupEqualsRecomputation: after every kind of write the stored
// rollup equals a recomputation from the rows, and the pages read from it show
// exactly what they show without it.
func TestHostRollupEqualsRecomputation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := imageEnv(t) // a1, a2 (tenant a), b1 (tenant b), n1 (none); one image on a1, a2, b1
	clock := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return clock }
	s.SetParkDays(30)
	s.SetThirdPartyRepos(true)
	loadFeeds(t, s)
	if err := s.RefreshRollups(ctx); err != nil { // the settings changed after the first writes
		t.Fatal(err)
	}
	verifyRollups(t, s, "after setup")

	// scan, rescan with removals and additions
	scan := func(host string, fs ...Finding) {
		t.Helper()
		if err := s.SaveScan(ctx, host, "h"+clock.String(), "db", fs); err != nil {
			t.Fatal(err)
		}
	}
	scan("a1", fnd("CVE-1", "CRITICAL", "2"), fnd("CVE-2", "HIGH", ""), codeExec("CVE-3", "CRITICAL", "", true), fnd("CVE-4", "LOW", "9"))
	verifyRollups(t, s, "scan a1")
	scan("a1", fnd("CVE-1", "CRITICAL", "2"), codeExec("CVE-5", "HIGH", "3", false))
	verifyRollups(t, s, "rescan a1 with removals")
	scan("b1")
	verifyRollups(t, s, "clean scan b1")

	// a failed scan changes no rollup input
	if err := s.SaveScanFailure(ctx, "a2", "boom"); err != nil {
		t.Fatal(err)
	}
	verifyRollups(t, s, "failed scan")

	// image scan, rescan with removals, failure
	saveNC(t, s, dg("1"), "CVE-9", "CVE-8", "CVE-7")
	verifyRollups(t, s, "image scan")
	saveNC(t, s, dg("1"), "CVE-9")
	verifyRollups(t, s, "image rescan with removals")
	if err := s.SaveImageScan(ctx, dg("1"), repoNC+"@"+dg("1"), "db", 0, []Finding{codeExec("CVE-6", "HIGH", "", true)}); err != nil {
		t.Fatal(err)
	}
	verifyRollups(t, s, "image code exec")
	if err := s.SaveImageScanFailure(ctx, dg("1"), repoNC+"@"+dg("1"), "boom"); err != nil {
		t.Fatal(err)
	}
	verifyRollups(t, s, "image scan failure")
	saveNC(t, s, dg("1"), "CVE-9", "CVE-8")
	verifyRollups(t, s, "image scan again")

	// assessments: package finding, image finding, then reopened by a fact change
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", notAffected("a1", "CVE-1")); err != nil {
		t.Fatal(err)
	}
	verifyRollups(t, s, "assessed package finding")
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", imgNA("a2", "CVE-9")); err != nil {
		t.Fatal(err)
	}
	verifyRollups(t, s, "assessed image finding")
	in := notAffected("a1", "CVE-5")
	in.NewFacts = []FactInput{{Key: "gitlab.public", Value: "no"}}
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", in); err != nil {
		t.Fatal(err)
	}
	verifyRollups(t, s, "assessed with a fact")
	if err := s.RevokeFactScoped(ctx, AllScope, "admin@x", "a1", "gitlab.public"); err != nil {
		t.Fatal(err)
	}
	verifyRollups(t, s, "fact revoked, assessment reopened")

	// KEV and EPSS
	if err := s.ReplaceKEV(ctx, []KEVRow{{CVE: "CVE-2", DateAdded: "2026-01-01"}}, "2026-11-01"); err != nil {
		t.Fatal(err)
	}
	verifyRollups(t, s, "KEV")
	if err := s.ReplaceEPSS(ctx, []EPSSRow{{CVE: "CVE-5", Score: 0.9, Percentile: 0.99}}, "2026-11-01"); err != nil {
		t.Fatal(err)
	}
	verifyRollups(t, s, "EPSS")

	// advisory matches of applications (github-repo findings)
	if err := s.SaveAdvisoryMatches(ctx, []Finding{{Host: "a1", Ecosystem: EcoGitHubRepo, Pkg: "app", Installed: "1", VulnID: "GHSA-1", Severity: "CRITICAL", Status: "affected"}}, nil); err != nil {
		t.Fatal(err)
	}
	verifyRollups(t, s, "advisory match")
	if err := s.PruneAdvisories(ctx, nil); err != nil {
		t.Fatal(err)
	}
	verifyRollups(t, s, "advisories pruned")

	// inventory: reboot flag and kernel packages, a new container set, origin data,
	// a tenant change (a2 moves to tenant b) and a removed host (b1)
	yes, no := true, false
	ctrs := []inventory.Container{ncCtr("nc", dg("1")), ncCtr("nc2", dg("2"))}
	pk := []inventory.Package{{Name: "linux-image-6.1.0-1-amd64", Version: "6.1.1", Arch: "amd64", SourceName: "linux", SourceVersion: "6.1.1"},
		{Name: "linux-image-6.1.0-2-amd64", Version: "6.1.2", Arch: "amd64", SourceName: "linux", SourceVersion: "6.1.2"}, {Name: "libx", Version: "1", Arch: "amd64"}}
	snaps := []HostSnapshot{
		{Name: "a1", ZabbixID: "1", TenantID: "a", RebootRequired: &no, ContainersKnown: true, Containers: ctrs, Packages: pk,
			Origin: &inventory.Origins{Known: true, Packages: []inventory.OutOfDistro{{Name: "libx", Version: "1", Origin: "Docker"}}},
			Files:  &inventory.Result[string]{Items: []string{"/opt/x"}}, Upgradable: []inventory.Upgradable{{Name: "libx", Current: "1", Candidate: "2"}}},
		{Name: "a2", ZabbixID: "2", TenantID: "b", ContainersKnown: true, Containers: ctrs[:1]},
		{Name: "n1", ZabbixID: "4", RebootRequired: &yes, Packages: pk},
		{Name: "new1", ZabbixID: "5", TenantID: "a"},
	}
	if err := s.ReplaceSnapshot(ctx, snaps); err != nil {
		t.Fatal(err)
	}
	verifyRollups(t, s, "snapshot: tenant change, host removed, host added")
	scan("a1", fnd("CVE-1", "CRITICAL", "2"), Finding{Pkg: "linux-image-6.1.0-1-amd64", Installed: "6.1.1", VulnID: "CVE-K", Severity: "CRITICAL", FixedVersion: "6.1.2", Status: "affected", SourceName: "linux", SourceVersion: "6.1.1"})
	verifyRollups(t, s, "kernel finding")
	saveNC(t, s, dg("2"), "CVE-9")
	verifyRollups(t, s, "second image")
	snaps[0].RebootRequired = &yes
	snaps[3].Packages = pk
	if err := s.ReplaceSnapshot(ctx, snaps); err != nil {
		t.Fatal(err)
	}
	verifyRollups(t, s, "snapshot: reboot pending")
	if err := s.ReplaceSnapshot(ctx, snaps); err != nil { // unchanged: nothing recomputed, still equal
		t.Fatal(err)
	}
	verifyRollups(t, s, "snapshot unchanged")

	// the clock: an assessment expires, a no-fix finding becomes parked
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", notAffected("a1", "CVE-1")); err != nil {
		t.Fatal(err)
	}
	scan("a1", fnd("CVE-1", "CRITICAL", "2"), fnd("CVE-2", "HIGH", ""))
	verifyRollups(t, s, "before the clock moves")
	before, _ := s.ListHosts(ctx)
	clock = clock.Add(40 * 24 * time.Hour) // past the 30 day default expiry and the parking age
	after, _ := s.ListHosts(ctx)
	if reflect.DeepEqual(before, after) {
		t.Errorf("expiry and parking must show without any write")
	}
	for _, h := range after {
		if h.Name == "a1" && h.VulnParked == 0 {
			t.Errorf("no-fix finding must be parked after 40 days: %+v", h)
		}
	}
	if err := s.RefreshRollups(ctx); err != nil { // the sweep rewrites the stale rows
		t.Fatal(err)
	}
	verifyRollups(t, s, "after the sweep")
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM host_rollup WHERE valid_until<>'' AND valid_until<=?`, clock.UTC().Format(time.RFC3339Nano)).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d stale rows after the sweep (%v)", n, err)
	}

	// a changed setting recomputes under the new signature
	s.SetParkDays(0)
	if err := s.RefreshRollups(ctx); err != nil {
		t.Fatal(err)
	}
	verifyRollups(t, s, "park off")
}

// TestHostRollupTenantScope: a tenant scope reads only the rollups of its own
// hosts, also when the host page narrows the scope to one host, and a host of
// another tenant or without tenant is never computed or returned for it.
func TestHostRollupTenantScope(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := imageEnv(t)
	for _, tc := range []struct {
		sc   Scope
		want []string
	}{
		{TenantScope("a"), []string{"a1", "a2"}},
		{TenantScope("b"), []string{"b1"}},
		{TenantScope("a", "b"), []string{"a1", "a2", "b1"}},
		{TenantScope("zz"), nil},
		{Scope{}, nil}, // the zero scope matches nothing
		{AllScope, []string{"a1", "a2", "b1", "n1"}},
	} {
		got, err := s.rollups(ctx, tc.sc)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != len(tc.want) {
			t.Errorf("%+v: %d rollups, want %v", tc.sc, len(got), tc.want)
		}
		for _, h := range tc.want {
			if got[h] == nil {
				t.Errorf("%+v: no rollup of %s", tc.sc, h)
			}
		}
		hs, err := s.ListHostsScoped(ctx, tc.sc)
		if err != nil || len(hs) != len(tc.want) {
			t.Errorf("%+v: list %d hosts, want %v (%v)", tc.sc, len(hs), tc.want, err)
		}
		st, err := s.HostStatusScoped(ctx, tc.sc)
		if err != nil || len(st) != len(tc.want) {
			t.Errorf("%+v: status %d hosts, want %v (%v)", tc.sc, len(st), tc.want, err)
		}
	}
	// the single host page: another tenant's host and a host without tenant do not exist for tenant a
	for _, h := range []string{"b1", "n1", "nope"} {
		if _, ok, err := s.GetHostScoped(ctx, TenantScope("a"), h); ok || err != nil {
			t.Errorf("tenant a must not get host %s (%v)", h, err)
		}
		if got, err := s.rollups(ctx, TenantScope("a").only(h)); err != nil || len(got) != 0 {
			t.Errorf("tenant a narrowed to %s read %v (%v)", h, got, err)
		}
	}
	if _, ok, _ := s.GetHostScoped(ctx, TenantScope("a"), "a1"); !ok {
		t.Error("tenant a must get its own host")
	}
	// the rollup rows are not readable around the scope: a missing row of an
	// out-of-scope host is not computed for a tenant scope either
	if _, err := s.db.ExecContext(ctx, `DELETE FROM host_rollup`); err != nil {
		t.Fatal(err)
	}
	got, err := s.rollups(ctx, TenantScope("a"))
	if err != nil || len(got) != 2 || got["b1"] != nil || got["n1"] != nil {
		t.Errorf("computed on the fly for tenant a: %v (%v)", got, err)
	}
	// one-host narrowing never widens: the narrowed scope of a tenant sees only that tenant's host
	one, err := s.ListHostsScoped(ctx, TenantScope("a").only("b1"))
	if err != nil || len(one) != 0 {
		t.Errorf("narrowing widened the scope: %v (%v)", one, err)
	}
}

// TestHostRollupKEVMovesThirdPartyCritical: a KEV or EPSS refresh changes the
// critical split of a host (a no-fix critical of a third-party package is
// lowered until the CVE is on KEV), so it must rewrite the rollup.
func TestHostRollupKEVMovesThirdPartyCritical(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := open(t)
	s.SetThirdPartyRepos(true)
	loadFeeds(t, s)
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "h", ZabbixID: "1",
		Packages: []inventory.Package{{Name: "libx", Version: "1", Arch: "amd64"}},
		Origin:   &inventory.Origins{Known: true, Packages: []inventory.OutOfDistro{{Name: "libx", Version: "1", Origin: "Docker"}}}}}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveScan(ctx, "h", "h", "db", []Finding{{Pkg: "libx", Installed: "1", VulnID: "CVE-T", Severity: "CRITICAL", Status: "affected"}}); err != nil {
		t.Fatal(err)
	}
	split := func() CriticalSplit {
		t.Helper()
		hs, err := s.ListHosts(ctx)
		if err != nil || len(hs) != 1 {
			t.Fatal(err)
		}
		h := hs[0]
		return CriticalSplit{h.CriticalActionable, h.CriticalNoFix, h.CriticalKernelCleanup, h.CriticalRebootNeeded, h.CriticalOrphaned, h.CriticalThirdParty}
	}
	if got := split(); got.ThirdParty != 1 || got.NoFix != 0 {
		t.Fatalf("lowered third-party critical: %+v", got)
	}
	verifyRollups(t, s, "third-party critical")
	if err := s.ReplaceKEV(ctx, []KEVRow{{CVE: "CVE-T", DateAdded: "2026-01-01"}}, "2026-11-01"); err != nil {
		t.Fatal(err)
	}
	if got := split(); got.ThirdParty != 0 || got.NoFix != 1 {
		t.Errorf("on KEV the critical is no longer lowered: %+v", got)
	}
	verifyRollups(t, s, "on KEV")
	if err := s.ClearFeed(ctx, FeedKEV); err != nil {
		t.Fatal(err)
	}
	if got := split(); got.ThirdParty != 1 {
		t.Errorf("KEV cleared: %+v", got)
	}
	verifyRollups(t, s, "KEV cleared")
}
