package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

// The third-party matcher runs after the scan: the upgrade that closes its finding can be older than the previous
// good scan. It is still a fix of that upgrade, not a change of the vulnerability data.
func TestHistoryVendorCloseByOlderChange(t *testing.T) {
	e := newLifeEnv(t, "h")
	e.scan("h", false, nil)
	save := func(fs ...Finding) {
		t.Helper()
		if err := e.s.SaveThirdPartyFindings(e.ctx, fs); err != nil {
			t.Fatal(err)
		}
	}
	vf := func(pkg, vuln string) Finding {
		return Finding{Host: "h", Ecosystem: EcoNVDCPE, Pkg: pkg, Installed: "1", VulnID: vuln, Severity: "HIGH", Status: "affected"}
	}
	save(vf("up", "CVE-1"), vf("gone", "CVE-2"), vf("same", "CVE-3"), vf("back", "CVE-4"))
	e.advance(time.Hour)
	up := e.addChange("h", "up", "up", "1", "2", e.clock)
	rm := e.addChange("h", "gone", "gone", "1", "", e.clock)
	e.addChange("h", "same", "same", "0", "1", e.clock)
	e.addChange("h", "back", "back", "1", "2", e.clock)
	e.addChange("h", "back", "back", "2", "1", e.clock)
	e.advance(time.Hour)
	e.scan("h", false, nil) // the good scan moves past the changes
	e.advance(time.Hour)
	save()
	for vuln, want := range map[string]struct {
		reason int
		change int64
	}{"CVE-1": {lifeFixed, up}, "CVE-2": {lifeRemoved, rm}, "CVE-3": {lifeDBChange, 0}, "CVE-4": {lifeDBChange, 0}} {
		if n := e.count(`SELECT COUNT(*) FROM finding_life WHERE vuln_id=? AND closed_at IS NOT NULL AND reason=? AND COALESCE(pkg_change_id,0)=?`,
			vuln, want.reason, want.change); n != 1 {
			t.Errorf("%s: want reason %d change %d\n%s", vuln, want.reason, want.change, e.dump())
		}
	}
	if n := e.count(`SELECT fixed_count FROM pkg_changes WHERE id=?`, up); n != 1 {
		t.Errorf("fixed_count of the upgrade = %d, want 1", n)
	}
}

func waitEnv(t *testing.T) (*imgEnv, func()) {
	t.Helper()
	e := newImgEnv(t, true)
	e.s.SetAdvisoryPolicy(AdvisoryPolicy{Enabled: true, Interval: time.Hour, UpdateCheck: true})
	atNewest := func(m MainSoftware) bool { return m.Compare == strings.TrimPrefix(m.Release.Latest, "v") }
	return e, func() {
		t.Helper()
		if err := e.s.SyncUpstreamWait(e.ctx, atNewest); err != nil {
			t.Fatal(err)
		}
	}
}

func waitCtr(name, tag, dig string) inventory.Container {
	return inventory.Container{Name: name, ImageRef: "traefik:" + tag, ImageDigest: dig, State: "running",
		ScanRef: "reg/traefik@" + dig, ImageSource: "https://github.com/traefik/traefik"}
}

// A container list that is no longer reported proves nothing about what runs: its findings do not wait for upstream,
// neither by the release nor by a newer image.
func TestUpstreamWaitStaleContainers(t *testing.T) {
	stale := HostSnapshot{Name: "h1", ZabbixID: "zh1"} // ContainersKnown false: the last list is kept, marked stale
	finding := ifnd("CVE-2026-1", "busybox", "1.36.1-r0", "HIGH", "1.36.1-r1")
	waiting := func(e *imgEnv) int {
		return e.count(`SELECT COUNT(*) FROM image_findings WHERE digest=? AND waiting_fix<>''`, imgDig(0))
	}

	t.Run("release", func(t *testing.T) {
		e, sync := waitEnv(t)
		e.snap(host("h1", waitCtr("traefik", "v3.1.0", imgDig(0))))
		e.scan(imgDig(0), nil, finding)
		if err := e.s.SaveRelease(e.ctx, "traefik/traefik", "v3.1.0", "release"); err != nil {
			t.Fatal(err)
		}
		sync()
		if waiting(e) != 1 {
			t.Fatal("current list: not waiting")
		}
		e.tick()
		e.snap(stale)
		sync()
		if waiting(e) != 0 {
			t.Fatal("stale list: still waiting")
		}
	})

	t.Run("newer image", func(t *testing.T) {
		e, sync := waitEnv(t)
		old := host("h1", waitCtr("traefik", "v3.1.0", imgDig(0)))
		newer := host("h2", waitCtr("traefik", "v3.2.0", imgDig(1)))
		e.snap(old, newer)
		e.scan(imgDig(0), nil, finding)
		e.scan(imgDig(1), nil, finding)
		sync()
		if waiting(e) != 1 {
			t.Fatal("current list: not waiting")
		}
		e.tick()
		e.snap(stale, newer)
		sync()
		if waiting(e) != 0 {
			t.Fatal("stale list: still waiting")
		}
	})
}

// A commit between the early read of the exception rows and the funnel must not be kept under the new data version.
func TestFunnelNotKeptAfterCommitBehindExceptionRead(t *testing.T) {
	s := cveWorld(t)
	ctx := context.Background()
	// the early read needs a pool with idle connections (canFan)
	pool, err := OpenReadPool(s, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pool.Close() }()
	pool.WarmConns(ctx)
	f := CombinedFilter{FindingFilter: FindingFilter{Query: "lib"}, Park: true}
	f.scope = AllScope
	f.setPark(pool)
	x := pool.startFunnelExc(ctx, AllScope, f, FunnelPages{})
	if x == nil {
		t.Fatal("no early read")
	}
	if _, err := x.wait(); err != nil {
		t.Fatal(err)
	}
	var vuln string
	if err := s.db.QueryRow(`SELECT vuln_id FROM finding_groups WHERE host='h02' AND ecosystem='os' AND fixed_version<>'' LIMIT 1`).Scan(&vuln); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AssessScoped(ctx, AllScope, "t@x", AssessInput{Host: "h02", VulnID: vuln, State: AssessNotAffected, Justification: "component_not_present", Note: "n"}); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.funnelCached(ctx, AllScope, f, FunnelPages{}, x); err != nil {
		t.Fatal(err)
	}
	kf := funnelFilter(f)
	kf.scope = AllScope
	kf.setPark(pool)
	if _, hit, _, _ := pool.keptFunnel(ctx, pool.funnelMemoKey(AllScope, kf, FunnelPages{})); hit {
		t.Fatal("the funnel of the old exception rows is kept")
	}
}

// A CVE that the scan reports without a fix and the vendor-repository match reports with one counts once.
func TestHostSoftwareCountsCVEOnce(t *testing.T) {
	ctx := context.Background()
	e := newPropEnv(t)
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "a", ZabbixID: "a", PackagesAt: *e.clock,
		OS: inventory.OS{ID: "debian", Version: "12"}, Packages: []inventory.Package{pkg("docker-ce", "1", "docker-ce")}}}); err != nil {
		t.Fatal(err)
	}
	e.scan(t, "a", Finding{Pkg: "docker-ce", Installed: "1", VulnID: "CVE-1", Severity: "LOW", Status: "affected"})
	if err := e.s.SaveThirdPartyFindings(ctx, []Finding{
		{Host: "a", Ecosystem: EcoNVDCPE, Pkg: "docker-ce", Installed: "1", VulnID: "CVE-1", Severity: "HIGH", Status: "affected", FixedVersion: "2"},
		{Host: "a", Ecosystem: EcoNVDCPE, Pkg: "docker-ce", Installed: "1", VulnID: "CVE-2", Severity: "LOW", Status: "affected"},
	}); err != nil {
		t.Fatal(err)
	}
	sw, err := e.s.HostSoftwarePageScoped(ctx, AllScope, "a", HostSoftwareFilter{}, 0, 25)
	if err != nil || len(sw.Rows) != 1 {
		t.Fatalf("%+v %v", sw, err)
	}
	if r := sw.Rows[0]; r.Open != 2 {
		t.Fatalf("CVE count %d, want 2: %+v", r.Open, r)
	}
}
