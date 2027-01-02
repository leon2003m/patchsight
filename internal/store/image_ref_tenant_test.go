package store

import (
	"testing"
	"time"

	"patchsight/internal/inventory"
)

// refCtr is a running container of digest d that names its image by ref.
func refCtr(name, ref, d string) inventory.Container {
	return inventory.Container{Name: name, ImageRef: ref, ImageDigest: d, ScanRef: ref + "@" + d, State: "running"}
}

func tenantHost(name, tenant string, cs ...inventory.Container) HostSnapshot {
	h := host(name, cs...)
	h.TenantID = tenant
	return h
}

// imgSeen reports what a tenant sees of the container findings of host on every
// read path the test covers: host page, /vulns (CVE list and finding list),
// counts (aggregate and rollup tables), the container list, the image detail and
// the history.
type imgSeen struct {
	hostScan, hostReason string
	hostFindings         int
	cveGroups            int
	combined             int
	cveAgg, rollupRows   int
	listScan             string
	detailScan           string
	detailFindings       int
	histFound            bool
	histContainers       int
}

func (e *imgEnv) seen(hostName, tenant, d, cve string) imgSeen {
	e.t.Helper()
	t := e.t
	sc := TenantScope(tenant)
	var r imgSeen
	cs, err := e.s.HostContainers(e.ctx, hostName)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cs {
		if c.ImageDigest == d {
			r.hostScan, r.hostReason, r.hostFindings = c.Scan, c.Reason, c.Total
		}
	}
	gl, err := e.s.ListCVEPage(e.ctx, sc, CombinedFilter{}, CVESpec{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	r.cveGroups = len(gl.Groups)
	cl, err := e.s.ListCombinedScoped(e.ctx, sc, CombinedFilter{}, 50)
	if err != nil {
		t.Fatal(err)
	}
	r.combined = cl.Total
	r.cveAgg = e.count(`SELECT COUNT(*) FROM cve_agg WHERE sc=?`, tenant)
	r.rollupRows = e.count(`SELECT COUNT(*) FROM count_rollup WHERE sc=?`, tenant)
	ll, err := e.s.ContainerListScoped(e.ctx, sc, ContainerListFilter{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range ll.Rows {
		if row.Host == hostName && row.Digest == d {
			r.listScan = row.Scan
		}
	}
	det, err := e.s.ImageDetailScoped(e.ctx, sc, d, "", false, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	r.detailScan, r.detailFindings = det.Scan, det.Total
	hc, err := e.s.HistoryCVE(e.ctx, sc, cve, HistKnown)
	if err != nil {
		t.Fatal(err)
	}
	r.histFound, r.histContainers = hc.Found, hc.EverContainers
	return r
}

func (e *imgEnv) verifyAgg(step string) {
	e.t.Helper()
	bad, err := e.s.VerifyAggregates(e.ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	if len(bad) > 0 {
		e.t.Fatalf("%s: VerifyAggregates: %v", step, bad)
	}
	e.verify(step)
}

// A host of tenant B that reports the private digest of tenant A under a
// repository of its own must not see A's scan result: the image is "not
// covered" for it until a scan through its own reference succeeds.
func TestImageRefCrossTenantNotCovered(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, true)
	d := imgDig(41)
	const cve = "CVE-2026-4101"
	ha := tenantHost("ha", "A", refCtr("app", "reg.a/private/app", d))
	hb := tenantHost("hb", "B", refCtr("fake", "reg.b/fake/app", d))
	e.snap(ha, hb)
	if err := e.s.SaveImageScan(e.ctx, d, "reg.a/private/app@"+d, "db", 0,
		[]Finding{ifnd(cve, "libz", "1", "HIGH", "2")}); err != nil {
		t.Fatal(err)
	}
	e.tick()
	e.snap(ha, hb) // a later snapshot must not prove B's reference either
	e.verifyAgg("after A's scan")

	a := e.seen("ha", "A", d, cve)
	if a.hostScan != ImageScanned || a.hostFindings != 1 || a.cveGroups != 1 || a.combined != 1 ||
		a.cveAgg == 0 || a.detailScan != ImageScanned || a.detailFindings != 1 || !a.histFound {
		t.Fatalf("tenant A does not see its own scan: %+v", a)
	}

	b := e.seen("hb", "B", d, cve)
	if b.hostScan != ImagePending || b.hostReason != RefUnprovenReason || b.hostFindings != 0 {
		t.Errorf("host page of hb: scan %q reason %q findings %d, want not covered", b.hostScan, b.hostReason, b.hostFindings)
	}
	if b.cveGroups != 0 || b.combined != 0 {
		t.Errorf("/vulns of tenant B lists A's findings: %d CVE groups, %d findings", b.cveGroups, b.combined)
	}
	if b.cveAgg != 0 || b.rollupRows != 0 {
		t.Errorf("counts of tenant B hold A's findings: cve_agg %d, count_rollup %d", b.cveAgg, b.rollupRows)
	}
	if b.listScan != ImagePending {
		t.Errorf("container list of tenant B: scan %q, want %q", b.listScan, ImagePending)
	}
	if b.detailScan != ImagePending || b.detailFindings != 0 {
		t.Errorf("image detail of tenant B: scan %q findings %d, want not covered", b.detailScan, b.detailFindings)
	}
	if b.histFound || b.histContainers != 0 {
		t.Errorf("history of tenant B shows A's CVE: found %v containers %d", b.histFound, b.histContainers)
	}
	ao, err := e.s.HistoryAsOf(e.ctx, TenantScope("B"), HistAsOfQuery{Vuln: cve, At: e.clock, Mode: HistKnown})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range ao.Containers {
		if c.State == HistOpen || len(c.Lives) > 0 {
			t.Errorf("as-of view of tenant B shows A's CVE on %s/%s: %+v", c.Host, c.Container, c)
		}
	}

	// A failed scan through B's own reference stays "not covered" with the error.
	if err := e.s.SaveImageRefFailure(e.ctx, d, "reg.b/fake/app@"+d, "manifest unknown", e.clock.Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	if b := e.seen("hb", "B", d, cve); b.hostScan == ImageScanned || b.hostFindings != 0 || b.cveGroups != 0 || b.cveAgg != 0 {
		t.Errorf("after a failed scan of B's ref: %+v", b)
	}
	e.verifyAgg("after B's failed ref")

	// A successful scan through B's own reference proves it: B now sees the findings.
	e.tick()
	if err := e.s.SaveImageScan(e.ctx, d, "reg.b/fake/app@"+d, "db", 0,
		[]Finding{ifnd(cve, "libz", "1", "HIGH", "2")}); err != nil {
		t.Fatal(err)
	}
	e.verifyAgg("after B's own scan")
	b = e.seen("hb", "B", d, cve)
	if b.hostScan != ImageScanned || b.hostFindings != 1 || b.cveGroups != 1 || b.combined != 1 || b.cveAgg == 0 ||
		b.listScan != ImageScanned || b.detailScan != ImageScanned || !b.histFound {
		t.Fatalf("tenant B does not see the findings after its own successful scan: %+v", b)
	}
}

// Two hosts of one tenant with the same real reference both see the result
// after one successful scan; a host that comes later sees it at once.
func TestImageRefSameTenantShared(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, true)
	d := imgDig(42)
	const cve = "CVE-2026-4201"
	h1 := tenantHost("h1", "A", refCtr("app", "reg.a/app", d))
	h2 := tenantHost("h2", "A", refCtr("app", "reg.a/app", d))
	e.snap(h1, h2)
	if err := e.s.SaveImageScan(e.ctx, d, "reg.a/app@"+d, "db", 0,
		[]Finding{ifnd(cve, "libz", "1", "HIGH", "2")}); err != nil {
		t.Fatal(err)
	}
	e.verifyAgg("after the scan")
	for _, h := range []string{"h1", "h2"} {
		if s := e.seen(h, "A", d, cve); s.hostScan != ImageScanned || s.hostFindings != 1 {
			t.Errorf("%s: %+v", h, s)
		}
	}
	if s := e.seen("h1", "A", d, cve); s.cveGroups != 1 || s.combined != 2 || s.listScan != ImageScanned || !s.histFound || s.histContainers != 2 {
		t.Errorf("tenant view: %+v", s)
	}
	e.tick()
	h3 := tenantHost("h3", "A", refCtr("app", "reg.a/app", d))
	e.snap(h1, h2, h3)
	e.verifyAgg("after a new host")
	if s := e.seen("h3", "A", d, cve); s.hostScan != ImageScanned || s.hostFindings != 1 || s.combined != 3 {
		t.Errorf("new host with the same reference: %+v", s)
	}
}
