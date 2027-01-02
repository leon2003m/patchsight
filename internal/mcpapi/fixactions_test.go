package mcpapi

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/proprank"
	"patchsight/internal/store"
)

const fxDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

func fxPkg(name, ver, src string) inventory.Package {
	return inventory.Package{Name: name, Version: ver, Arch: "amd64", SourceName: src, SourceVersion: ver}
}

// fxHosts: fx-deb (ubuntu VM, tenant a) has package, kernel, assessed, not fixable
// and low findings; fx-pve (physical, pve-manager installed) one package; fx-dock
// (tenant a) runs two containers of one image whose scan has fixable, unfixable,
// VEX-lowered and assessed findings.
func fxHosts() []extraHost {
	var out []extraHost
	deb := extraHost{snap: store.HostSnapshot{Name: "fx-deb", TenantID: "a", IPs: []string{"10.40.0.1"}, VirtContainer: "none", VirtMachine: "kvm",
		OS: inventory.OS{ID: "ubuntu", Version: "24.04", Pretty: "Ubuntu 24.04 LTS"},
		Packages: []inventory.Package{fxPkg("openssl", "1", "openssl"), fxPkg("curl", "1", "curl"), fxPkg("bash", "1", "bash"), fxPkg("nofix", "1", "nofix"),
			fxPkg("linux-image-6.8.0-87-generic", "6.8.0-87.88", "linux"), fxPkg("linux-headers-6.8.0-87", "6.8.0-87.88", "linux")},
		Upgradable: []inventory.Upgradable{{Name: "openssl", Current: "1", Candidate: "2"}, {Name: "curl", Current: "1", Candidate: "2"},
			{Name: "bash", Current: "1", Candidate: "2"}, {Name: "linux-image-6.8.0-87-generic", Current: "6.8.0-87.88", Candidate: "6.8.0-100.100"}}}}
	crit := func(f store.Finding) store.Finding {
		f.AttackVector, f.PrivRequired, f.Impact, f.RemoteUnauth = "network", "none", "code-exec", true
		return f
	}
	deb.findings = []store.Finding{
		crit(store.Finding{Pkg: "openssl", Installed: "1", VulnID: "CVE-2026-5001", Severity: "HIGH", FixedVersion: "2", Status: "fixed", SourceName: "openssl", SourceVersion: "1"}),
		{Pkg: "curl", Installed: "1", VulnID: "CVE-2026-5002", Severity: "LOW", FixedVersion: "2", Status: "fixed", SourceName: "curl", SourceVersion: "1",
			AttackVector: "local", PrivRequired: "low", Impact: "dos"},
		crit(store.Finding{Pkg: "bash", Installed: "1", VulnID: "CVE-2026-5003", Severity: "HIGH", FixedVersion: "2", Status: "fixed", SourceName: "bash", SourceVersion: "1"}), // assessed below
		crit(store.Finding{Pkg: "nofix", Installed: "1", VulnID: "CVE-2026-5004", Severity: "CRITICAL", Status: "affected", SourceName: "nofix", SourceVersion: "1"}),
	}
	for _, p := range []string{"linux-image-6.8.0-87-generic", "linux-headers-6.8.0-87"} {
		deb.findings = append(deb.findings, crit(store.Finding{Pkg: p, Installed: "6.8.0-87.88", FixedVersion: "6.8.0-100.100", Status: "fixed", VulnID: "CVE-2026-5005",
			Severity: "CRITICAL", SourceName: "linux", SourceVersion: "6.8.0-87.88"}))
	}
	pve := extraHost{snap: store.HostSnapshot{Name: "fx-pve", TenantID: "a", IPs: []string{"10.40.0.2"}, VirtContainer: "none", VirtMachine: "none",
		OS:         inventory.OS{ID: "debian", Version: "12", Pretty: "Debian GNU/Linux 12 (bookworm)"},
		Packages:   []inventory.Package{fxPkg("pve-manager", "8", "pve-manager"), fxPkg("zlib1g", "1", "zlib")},
		Upgradable: []inventory.Upgradable{{Name: "zlib1g", Current: "1", Candidate: "2"}}}}
	pve.findings = []store.Finding{{Pkg: "zlib1g", Installed: "1", VulnID: "CVE-2026-5006", Severity: "MEDIUM", FixedVersion: "2", Status: "fixed", SourceName: "zlib", SourceVersion: "1",
		AttackVector: "local", PrivRequired: "low", Impact: "dos"}}
	ctr := func(name, project string) inventory.Container {
		return inventory.Container{Name: name, ImageRef: "reg.example/app:1", ImageDigest: fxDigest, ComposeProject: project, State: "running",
			ScanRef: "reg.example/app@" + fxDigest, ComposeWorkingDir: "/srv/" + project, ComposeConfigFiles: "/srv/" + project + "/compose.yml"}
	}
	dock := extraHost{snap: store.HostSnapshot{Name: "fx-dock", TenantID: "a", IPs: []string{"10.40.0.3"}, VirtContainer: "none", VirtMachine: "kvm", ContainersKnown: true,
		Containers: []inventory.Container{ctr("web", "shop"), ctr("web2", "blog")}}}
	dock.snap.Packages = []inventory.Package{fxPkg("tzdata", "1", "tzdata")}
	dock.snap.Upgradable = []inventory.Upgradable{{Name: "tzdata", Current: "1", Candidate: "2"}}
	dock.findings = []store.Finding{{Pkg: "tzdata", Installed: "1", VulnID: "CVE-2026-5007", Severity: "LOW", FixedVersion: "2", Status: "fixed", SourceName: "tzdata", SourceVersion: "1",
		AttackVector: "local", PrivRequired: "low", Impact: "dos"}}
	out = append(out, deb, pve, dock)
	return out
}

func fxFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	f := newFixtureWith(t, func(o *Options) { o.Rank = fxRank{} }, fxHosts())
	f.st.SetVEX(true, 0)
	// nothing is lowered unless both exploitability feeds have data
	if err := f.st.ReplaceKEV(ctx, []store.KEVRow{{CVE: "CVE-1999-0001", DateAdded: "2024-01-01"}}, "d"); err != nil {
		t.Fatal(err)
	}
	if err := f.st.ReplaceEPSS(ctx, []store.EPSSRow{{CVE: "CVE-1999-0001", Score: 0.01, Percentile: 0.1}}, "d"); err != nil {
		t.Fatal(err)
	}
	img := []store.Finding{
		{Pkg: "libx", Installed: "1", VulnID: "CVE-2026-6001", Severity: "CRITICAL", FixedVersion: "3", Status: "fixed", AttackVector: "network", PrivRequired: "none", Impact: "code-exec", RemoteUnauth: true},
		{Pkg: "liby", Installed: "1", VulnID: "CVE-2026-6002", Severity: "LOW", FixedVersion: "2", Status: "fixed", AttackVector: "local", PrivRequired: "low", Impact: "dos"},
		{Pkg: "libz", Installed: "1", VulnID: "CVE-2026-6003", Severity: "CRITICAL", Status: "affected", AttackVector: "network", PrivRequired: "none", Impact: "code-exec"},
		{Pkg: "libv", Installed: "1", VulnID: "CVE-2026-6004", Severity: "HIGH", FixedVersion: "2", Status: "fixed", AttackVector: "network", PrivRequired: "none", Impact: "code-exec",
			VexStatus: "not_affected", VexStatement: "vulnerable_code_not_in_execute_path", VexSource: "OpenVEX", VexURL: "https://vex.example/d"},
		{Pkg: "liba", Installed: "1", VulnID: "CVE-2026-6005", Severity: "HIGH", FixedVersion: "2", Status: "fixed", AttackVector: "network", PrivRequired: "none", Impact: "code-exec"}, // assessed below
		{Pkg: "linux-image-6.8.0-1-generic", Installed: "6.8", VulnID: "CVE-2026-6006", Severity: "HIGH", FixedVersion: "6.9", Status: "fixed"},                                          // no effect in a container
	}
	if err := f.st.SaveImageScan(ctx, fxDigest, "reg.example/app@"+fxDigest, "db", 0, img); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.AssessScoped(ctx, store.AllScope, "x", store.AssessInput{Host: "fx-deb", VulnID: "CVE-2026-5003", State: store.AssessNotAffected,
		Justification: "component_not_present", Note: "n"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.AssessScoped(ctx, store.AllScope, "x", store.AssessInput{Host: "fx-dock", VulnID: "CVE-2026-6005", Image: "reg.example/app", State: store.AssessNotAffected,
		Justification: "component_not_present", Note: "n"}); err != nil {
		t.Fatal(err)
	}
	return f
}

// fxRank puts one CVE in KEV and gives another an EPSS score.
type fxRank struct{}

func (fxRank) Signals(_ context.Context, cves, _ []string) (proprank.Signals, error) {
	s := proprank.Signals{KEVState: proprank.FeedOK, EPSSState: proprank.FeedOK, KEV: map[string]bool{}, EPSS: map[string]float64{}}
	for _, c := range cves {
		switch c {
		case "CVE-2026-5002":
			s.KEV[c] = true
		case "CVE-2026-5001":
			s.EPSS[c] = 0.42
		}
	}
	return s, nil
}

func (f *fixture) fix(t *testing.T, u user, args map[string]any) ListFixActionsOut {
	t.Helper()
	var out ListFixActionsOut
	r := f.call(t, u, "list_fix_actions", args, &out)
	if r.Result.IsError || r.Error != nil {
		t.Fatalf("list_fix_actions %v: %s", args, r.errText())
	}
	return out
}

func rowsBy(out ListFixActionsOut) map[string]FixAction {
	m := map[string]FixAction{}
	for _, a := range out.Actions {
		m[a.Host+"/"+a.Package+a.Container] = a
	}
	return m
}

var allBuckets = []string{"do_now", "matters", "background"}

func TestListFixActionsRows(t *testing.T) {
	f := fxFixture(t)
	out := f.fix(t, uAll, map[string]any{"bucket": allBuckets, "limit": 200})
	by := rowsBy(out)
	if out.GeneratedAt == "" || out.KEVFeed != "ok" || out.NextCursor != "" {
		t.Errorf("header: %+v", out)
	}
	// host package: plain upgrade
	o := by["fx-deb/openssl"]
	if o.Location != "host_package" || o.Installed != "1" || o.TargetVersion != "2" || o.Action != "upgrade" || !o.FixClear || o.RebootNeeded ||
		o.Tier != "now" || o.Bucket != "do_now" || o.WorstSeverity != "HIGH" || o.CVECount != 1 || o.CVEsTotal != 1 || len(o.CVEs) != 1 || o.CVEs[0] != "CVE-2026-5001" ||
		o.KEV || o.MaxEPSS == nil || *o.MaxEPSS != 0.42 || len(o.ActionID) != 32 {
		t.Errorf("openssl: %+v", o)
	}
	if o.HostOSFamily != "ubuntu" || o.HostOSVersion != "24.04" || o.MachineType != "vm" || o.IsPVENode != "no" {
		t.Errorf("host facts: %+v", o)
	}
	// plan tier, low severity, KEV: still background by severity; KEV flag set
	c := by["fx-deb/curl"]
	if c.Tier != "plan" || c.Bucket != "do_now" && c.Bucket != "background" || !c.KEV {
		t.Errorf("curl: %+v", c)
	}
	// kernel: action kernel, never fix_clear, reboot needed
	k := by["fx-deb/linux-image-6.8.0-87-generic"]
	if k.Action != "kernel" || k.FixClear || !k.RebootNeeded || k.TargetVersion != "6.8.0-100.100" || k.Tier != "now" {
		t.Errorf("kernel: %+v", k)
	}
	// assessed (not affected) and no-fix findings are no actions
	for _, gone := range []string{"fx-deb/bash", "fx-deb/nofix"} {
		if _, ok := by[gone]; ok {
			t.Errorf("%s is an action", gone)
		}
	}
	// pve node, physical, debian
	z := by["fx-pve/zlib1g"]
	if z.IsPVENode != "yes" || z.MachineType != "physical" || z.HostOSFamily != "debian" || z.Bucket != "background" || z.Tier != "plan" {
		t.Errorf("zlib: %+v", z)
	}
	// containers: one row per container, fixable findings only, not VEX-lowered, not assessed, no kernel package
	w := by["fx-dock/web"]
	if w.Location != "container" || w.Container != "web" || w.ImageDigest != fxDigest || w.ImageRef != "reg.example/app:1" || w.ComposeProject != "shop" || w.State != "running" ||
		w.FixableInImage != 2 || w.CVECount != 2 || w.CVEsTotal != 2 || w.Tier != "now" || w.Bucket != "do_now" || w.WorstSeverity != "CRITICAL" || w.FixClear || w.Action != "" ||
		w.ComposeWorkingDir != "/srv/shop" || w.ComposeConfigFiles != "/srv/shop/compose.yml" || !strings.Contains(w.Note, "rebuilt upstream") || w.MachineType != "vm" {
		t.Errorf("container web: %+v", w)
	}
	// both containers run the image of the image update of the funnel (a CVE of tier now with a fix), so both are do_now
	if w2 := by["fx-dock/web2"]; w2.ComposeWorkingDir != "/srv/blog" || w2.ActionID == w.ActionID || w2.Bucket != "do_now" {
		t.Errorf("container web2: %+v", w2)
	}
	for _, id := range w.CVEs {
		if id == "CVE-2026-6004" || id == "CVE-2026-6005" || id == "CVE-2026-6006" || id == "CVE-2026-6003" {
			t.Errorf("container row lists %s", id)
		}
	}
	if out.Skipped.VEXLowered != 2 {
		t.Errorf("skipped: %+v", out.Skipped)
	}
	// freshness per host of the rows
	hosts := map[string]FixHostInfo{}
	for _, h := range out.Hosts {
		hosts[h.Name] = h
	}
	if h := hosts["fx-deb"]; h.LastScanAt == "" || !h.LastScanOK || h.LastReportAt == "" || h.LastReportAt != h.PackagesAt /* the fixture sets the package list clock, the only Zabbix time */ {
		t.Errorf("host info: %+v", h)
	}
	// stable ids: the same call gives the same ids
	again := rowsBy(f.fix(t, uAll, map[string]any{"bucket": allBuckets, "limit": 200}))
	for k, a := range by {
		if again[k].ActionID != a.ActionID {
			t.Errorf("%s: id changed", k)
		}
	}
	// order: host, location, name
	for i := 1; i < len(out.Actions); i++ {
		a, b := out.Actions[i-1], out.Actions[i]
		if a.Host > b.Host || (a.Host == b.Host && a.Location > b.Location) || (a.Host == b.Host && a.Location == b.Location && rowName(a) >= rowName(b)) {
			t.Errorf("order: %s/%s/%s before %s/%s/%s", a.Host, a.Location, rowName(a), b.Host, b.Location, rowName(b))
		}
	}
}

func TestListFixActionsFilters(t *testing.T) {
	f := fxFixture(t)
	// default: do_now and matters
	def := rowsBy(f.fix(t, uAll, map[string]any{"limit": 200}))
	if _, ok := def["fx-pve/zlib1g"]; ok {
		t.Error("a background action is in the default list")
	}
	if _, ok := def["fx-deb/openssl"]; !ok {
		t.Error("openssl missing in the default list")
	}
	// tier
	for _, tier := range []string{"now", "soon", "plan"} {
		for _, a := range f.fix(t, uAll, map[string]any{"bucket": allBuckets, "tier": []string{tier}, "limit": 200}).Actions {
			if a.Tier != tier {
				t.Errorf("tier %s: row %s has %s", tier, a.Package+a.Container, a.Tier)
			}
		}
	}
	if n := len(f.fix(t, uAll, map[string]any{"bucket": allBuckets, "tier": []string{"plan"}}).Actions); n == 0 {
		t.Error("no plan rows")
	}
	// location and host
	for _, a := range f.fix(t, uAll, map[string]any{"bucket": allBuckets, "location": "container"}).Actions {
		if a.Location != "container" {
			t.Errorf("location filter: %+v", a)
		}
	}
	for _, a := range f.fix(t, uAll, map[string]any{"bucket": allBuckets, "location": "host_package", "host": "fx-deb"}).Actions {
		if a.Location != "host_package" || a.Host != "fx-deb" {
			t.Errorf("host filter: %+v", a)
		}
	}
	// bad input
	for _, args := range []map[string]any{{"tier": []string{"never"}}, {"bucket": []string{"x"}}, {"location": "vm"}, {"cursor": "!!"}, {"limit": 0 + MaxFixLimit + 1}} {
		if r := f.call(t, uAll, "list_fix_actions", args, nil); !r.Result.IsError && r.Error == nil {
			t.Errorf("accepted %v", args)
		}
	}
}

// The do_now rows are exactly the units of the funnel box "Package updates to
// install now" on /vulns (the store computes both).
func TestListFixActionsDoNowEqualsFunnel(t *testing.T) {
	f := fxFixture(t)
	if err := f.st.ReplaceKEV(context.Background(), []store.KEVRow{{CVE: "CVE-2026-5002", DateAdded: "2026-01-01"}}, "2026-01-01"); err != nil {
		t.Fatal(err)
	}
	gl, _, err := f.st.ListFindingsPage(context.Background(), store.AllScope, store.CombinedFilter{Park: true}, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	page := map[string]bool{}
	for _, u := range gl.Funnel.Updates {
		page[u.Host+"|"+u.Package] = true
	}
	if len(page) == 0 {
		t.Fatal("the page lists no update to install now")
	}
	got := map[string]bool{}
	for _, a := range f.fix(t, uAll, map[string]any{"bucket": []string{"do_now"}, "location": "host_package", "limit": 200}).Actions {
		pkg := a.Package
		if a.Action == "kernel" {
			pkg = "kernel"
		}
		got[a.Host+"|"+pkg] = true
	}
	for k := range page {
		if !got[k] {
			t.Errorf("the page lists %s, the tool does not", k)
		}
	}
	for k := range got {
		if !page[k] {
			t.Errorf("the tool lists %s, the page does not", k)
		}
	}
	if !got["fx-deb|kernel"] || !got["fx-deb|openssl"] || !got["fx-deb|curl"] {
		t.Errorf("do_now: %v", got)
	}
}

func TestListFixActionsTenantIsolation(t *testing.T) {
	f := fxFixture(t)
	b := f.fix(t, uB, map[string]any{"bucket": allBuckets, "limit": 200})
	if len(b.Actions) == 0 {
		t.Fatal("tenant b sees nothing")
	}
	for _, a := range b.Actions {
		if a.Host != "bravo-web" {
			t.Errorf("tenant b sees %s", a.Host)
		}
	}
	for _, h := range b.Hosts {
		if h.Name != "bravo-web" {
			t.Errorf("tenant b gets freshness of %s", h.Name)
		}
	}
	a := f.fix(t, uA, map[string]any{"bucket": allBuckets, "limit": 200})
	for _, x := range a.Actions {
		if strings.HasPrefix(x.Host, "bravo") || x.Host == "orphan-x" {
			t.Errorf("tenant a sees %s", x.Host)
		}
	}
	// asking for another tenant's host by name gives nothing, not an error
	if n := len(f.fix(t, uA, map[string]any{"host": "bravo-web", "bucket": allBuckets}).Actions); n != 0 {
		t.Errorf("tenant a reads bravo-web: %d rows", n)
	}
	// a cursor taken from a wider caller does not widen the narrow one
	wide := f.fix(t, uAll, map[string]any{"bucket": allBuckets, "limit": 1})
	for _, x := range f.fix(t, uB, map[string]any{"bucket": allBuckets, "cursor": wide.NextCursor}).Actions {
		if x.Host != "bravo-web" {
			t.Errorf("cursor widened the scope: %s", x.Host)
		}
	}
}

// Every row exactly once through the cursor, over more than a thousand rows.
func TestListFixActionsCursorOverThousandRows(t *testing.T) {
	var hosts []extraHost
	for i := 0; i < 4; i++ {
		h := extraHost{snap: store.HostSnapshot{Name: fmt.Sprintf("many-%d", i), TenantID: "a", IPs: []string{fmt.Sprintf("10.50.0.%d", i+1)}, VirtContainer: "none", VirtMachine: "kvm"}}
		for j := 0; j < 320; j++ {
			p := fmt.Sprintf("pkg%03d", j)
			h.snap.Packages = append(h.snap.Packages, fxPkg(p, "1", p))
			h.snap.Upgradable = append(h.snap.Upgradable, inventory.Upgradable{Name: p, Current: "1", Candidate: "2"})
			h.findings = append(h.findings, store.Finding{Pkg: p, Installed: "1", VulnID: fmt.Sprintf("CVE-2026-%d%03d", 7000+i, j), Severity: "HIGH", FixedVersion: "2", Status: "fixed",
				SourceName: p, SourceVersion: "1", AttackVector: "network", PrivRequired: "none", Impact: "code-exec", RemoteUnauth: true})
		}
		hosts = append(hosts, h)
	}
	f := newFixtureWith(t, nil, hosts)
	args := map[string]any{"limit": MaxFixLimit}
	seen := map[string]bool{}
	var total, pages int
	for {
		out := f.fix(t, uAll, args)
		total = out.Total
		pages++
		for _, a := range out.Actions {
			k := a.Host + "/" + a.Package
			if seen[k] {
				t.Fatalf("%s twice", k)
			}
			seen[k] = true
		}
		if out.NextCursor == "" {
			break
		}
		if pages > 50 {
			t.Fatal("no end")
		}
		args = map[string]any{"limit": MaxFixLimit, "cursor": out.NextCursor}
	}
	if total < 1280 || len(seen) != total || pages < 7 {
		t.Errorf("total %d, seen %d, pages %d", total, len(seen), pages)
	}
}

// The answer is bounded in time on a larger inventory.
func TestListFixActionsBoundedTime(t *testing.T) {
	var hosts []extraHost
	for i := 0; i < 30; i++ {
		h := manyFindingsHost(fmt.Sprintf("fast-%02d", i), 400)
		h.snap.VirtContainer, h.snap.VirtMachine = "none", "kvm"
		for j := range h.findings {
			h.findings[j].FixedVersion, h.findings[j].Status = "2", "fixed"
		}
		hosts = append(hosts, h)
	}
	f := newFixtureWith(t, nil, hosts)
	start := time.Now()
	out := f.fix(t, uAll, map[string]any{"bucket": allBuckets, "limit": MaxFixLimit})
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("12000 findings took %s", d)
	}
	if out.Total < 90 {
		t.Errorf("total %d", out.Total)
	}
}

func TestListFixActionsLastResultStillVulnerable(t *testing.T) {
	ctx := context.Background()
	f := fxFixture(t)
	st := f.st
	// a proposal on fx-pve ended still_vulnerable on the same CVE and package
	ps, err := st.ListProposals(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	var id int64
	for _, p := range ps {
		if p.Host == "fx-pve" {
			id = p.ID
		}
	}
	if id == 0 {
		t.Fatal("no proposal for fx-pve")
	}
	aid, err := st.CreateProposalApproval(ctx, "admin", id, "fx-pve", store.OSUpdateTemplate, "{}")
	if err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{"started", "success"} {
		if err := st.FinishApproval(ctx, "system", aid, status, 7, ""); err != nil {
			t.Fatal(err)
		}
	}
	// a package list newer than the finished task, and the CVE is still there
	if err := st.SyncProposals(ctx, "fx-pve", time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	by := rowsBy(f.fix(t, uAll, map[string]any{"bucket": allBuckets, "limit": 200}))
	if z := by["fx-pve/zlib1g"]; z.LastResult != "still_vulnerable" || z.LastResultAt == "" {
		t.Errorf("zlib: %+v", z)
	}
	if o := by["fx-deb/openssl"]; o.LastResult != "" {
		t.Errorf("openssl: %+v", o)
	}
}
