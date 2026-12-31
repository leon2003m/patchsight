package web

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
	"patchsight/internal/vuln"
)

func attackEnv(t *testing.T) *env {
	t.Helper()
	e := setup(t, false)
	ctx := context.Background()
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{
		{Name: "dmz1", ZabbixID: "1", IPs: []string{"10.1.0.5"}},
		{Name: "mgmt1", ZabbixID: "2", IPs: []string{"10.2.0.7", "2001:db8:1::7"}},
		{Name: "noip", ZabbixID: "3"},
	}); err != nil {
		t.Fatal(err)
	}
	mk := func(id, av, impact string, remote bool) store.Finding {
		return store.Finding{Pkg: "openssl", Installed: "1", VulnID: id, Severity: "HIGH", Status: "affected", Title: "t " + id,
			AttackVector: av, PrivRequired: "none", UserInteraction: "none", Impact: impact, RemoteUnauth: remote}
	}
	for _, h := range []string{"dmz1", "mgmt1", "noip"} {
		f1 := mk("CVE-2026-0001", "network", store.ImpactCodeExec, true)
		f1.FixedVersion = "2" // a would-be-now finding without a fix is "watch", not Now
		fs := []store.Finding{f1, mk("CVE-2026-0002", "local", store.ImpactPrivesc, false),
			{Pkg: "bash", Installed: "1", VulnID: "CVE-2026-0003", Severity: "LOW", Status: "affected", Title: "no cvss"}}
		if err := e.st.SaveScan(ctx, h, "h", "d", fs); err != nil {
			t.Fatal(err)
		}
	}
	e.srv.vulnDB = func() vuln.DBStatus { return vuln.DBStatus{Present: true, UpdatedAt: time.Now()} }
	e.h = e.srv.Handler()
	return e
}

func TestVulnsAttackFilters(t *testing.T) {
	t.Parallel()
	e := attackEnv(t)
	get := func(q string) (int, string) {
		w := do(e, "GET", findingsPath("/vulns"+q), viewer, nil)
		return w.Code, w.Body.String()
	}
	_, body := get("")
	for _, want := range []string{"REMOTE, NO LOGIN", "code execution", "privilege escalation", `class="unk">unknown`, "Attack vector"} {
		if !strings.Contains(body, want) {
			t.Errorf("default view lacks %q", want)
		}
	}
	// vector=network keeps the unknown findings and says how many.
	_, body = get("?vector=network")
	if !strings.Contains(body, "CVE-2026-0001") || strings.Contains(body, "CVE-2026-0002") || !strings.Contains(body, "CVE-2026-0003") {
		t.Errorf("vector=network result wrong")
	}
	if !strings.Contains(body, "3 finding(s) with unknown attack vector are included") {
		t.Errorf("unknown count missing:\n%s", body)
	}
	// Intended change: a local/adjacent/physical vector lists exact matches only
	// and the banner says how many unknown ones were left out, with a link.
	_, body = get("?vector=local")
	if !strings.Contains(body, "CVE-2026-0002") || strings.Contains(body, "CVE-2026-0001") || strings.Contains(body, "CVE-2026-0003") {
		t.Errorf("vector=local result wrong")
	}
	if !strings.Contains(body, "3 finding(s) with unknown attack vector are not listed here") || !strings.Contains(body, `<a href="/vulns?view=findings">show them (all vectors)</a>`) {
		t.Errorf("left-out banner missing:\n%s", body)
	}
	_, body = get("?vector=local&hide_unknown=1")
	if strings.Contains(body, "CVE-2026-0003") || strings.Contains(body, "are included") || strings.Contains(body, "not listed here") {
		t.Error("hide_unknown did not hide the unknown finding")
	}
	_, body = get("?remote=1&hide_unknown=1")
	if !strings.Contains(body, "CVE-2026-0001") || strings.Contains(body, "CVE-2026-0002") {
		t.Error("remote filter wrong")
	}
	_, body = get("?impact=privesc")
	if !strings.Contains(body, "3 finding(s) with unknown impact are included") {
		t.Errorf("unknown impact count missing")
	}
	// Search with wildcards is literal and the form value is escaped.
	_, body = get("?q=%25")
	if !strings.Contains(body, "No findings") {
		t.Error("% matched everything")
	}
	_, body = get(`?q=%22%3E%3Cscript%3E`)
	if strings.Contains(body, "<script>") {
		t.Error("query not escaped")
	}
	// Invalid enum values are ignored, not trusted.
	if code, _ := get("?vector=bogus&impact=bogus"); code != http.StatusOK {
		t.Errorf("status %d", code)
	}
}

// A host with many unknown-vector HIGH findings and a few local ones: vector=local
// shows the local ones first, the unknowns are counted in the banner.
func TestVulnsLocalVectorNotBuriedByUnknown(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	ctx := context.Background()
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "big1", ZabbixID: "1"}}); err != nil {
		t.Fatal(err)
	}
	var fs []store.Finding
	for i := 0; i < 60; i++ {
		fs = append(fs, store.Finding{Pkg: "unk", Installed: "1", VulnID: fmt.Sprintf("CVE-2026-1%03d", i), Severity: "HIGH", Status: "affected", Title: "unk"})
	}
	for i := 0; i < 3; i++ {
		fs = append(fs, store.Finding{Pkg: "loc", Installed: "1", VulnID: fmt.Sprintf("CVE-2026-2%03d", i), Severity: "HIGH", Status: "affected", Title: "loc",
			AttackVector: "local", PrivRequired: "low", UserInteraction: "none", Impact: store.ImpactPrivesc})
	}
	if err := e.st.SaveScan(ctx, "big1", "h", "d", fs); err != nil {
		t.Fatal(err)
	}
	e.srv.vulnDB = func() vuln.DBStatus { return vuln.DBStatus{Present: true, UpdatedAt: time.Now()} }
	e.h = e.srv.Handler()
	body := do(e, "GET", "/vulns?view=findings&vector=local", viewer, nil).Body.String()
	for i := 0; i < 3; i++ {
		if !strings.Contains(body, fmt.Sprintf("CVE-2026-2%03d", i)) {
			t.Errorf("local finding %d missing", i)
		}
	}
	if strings.Contains(body, "CVE-2026-1000") || !strings.Contains(body, "60 finding(s) with unknown attack vector are not listed here") || !strings.Contains(body, "3 findings:") {
		t.Errorf("unexpected local view:\n%s", body)
	}
	body = do(e, "GET", "/vulns?view=findings&vector=network", viewer, nil).Body.String()
	if !strings.Contains(body, "CVE-2026-1000") || strings.Contains(body, "CVE-2026-2000") || !strings.Contains(body, "60 finding(s) with unknown attack vector are included") {
		t.Error("vector=network must still include the unknowns")
	}
}

func TestSubnetFilter(t *testing.T) {
	t.Parallel()
	e := attackEnv(t)
	body := do(e, "GET", "/vulns?view=findings&subnet=10.1.0.0/24", viewer, nil).Body.String()
	if !strings.Contains(body, `href="/hosts/dmz1"`) || strings.Contains(body, `href="/hosts/mgmt1"`) {
		t.Error("subnet filter did not select dmz1 only")
	}
	if !strings.Contains(body, `href="/hosts/noip"`) || !strings.Contains(body, "1 host(s) without a known IP are included") {
		t.Errorf("host without IP dropped or not counted:\n%s", body)
	}
	body = do(e, "GET", "/vulns?view=findings&subnet=10.1.0.0/24&hide_unknown=1", viewer, nil).Body.String()
	if strings.Contains(body, `href="/hosts/noip"`) {
		t.Error("hide_unknown kept the host without IP")
	}
	body = do(e, "GET", "/vulns?view=findings&subnet=2001:db8:1::/64&hide_unknown=1", viewer, nil).Body.String()
	if !strings.Contains(body, `href="/hosts/mgmt1"`) || strings.Contains(body, `href="/hosts/dmz1"`) {
		t.Error("IPv6 subnet")
	}
	// No host in the subnet: nothing, not everything.
	body = do(e, "GET", "/vulns?view=findings&subnet=192.168.0.0/16&hide_unknown=1", viewer, nil).Body.String()
	if !strings.Contains(body, "No findings") {
		t.Error("empty subnet matched hosts")
	}
	for _, bad := range []string{"10.1.0.0", "10.1.0.0/33", "foo", "fe80::1%25eth0/64", strings.Repeat("1", 100)} {
		w := do(e, "GET", "/vulns?view=findings&subnet="+bad, viewer, nil)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Subnet filter not applied") {
			t.Errorf("%q: status %d", bad, w.Code)
		}
	}
	// Hosts page: filter, IPs shown, "IP unknown".
	body = do(e, "GET", "/hosts", viewer, nil).Body.String()
	for _, want := range []string{"10.1.0.5", "10.2.0.7, 2001:db8:1::7", "IP unknown", `<option value="10.1.0.0/24">`, `<option value="2001:db8:1::/64">`} {
		if !strings.Contains(body, want) {
			t.Errorf("hosts page lacks %q", want)
		}
	}
	if !strings.Contains(body, `<select name="subnet"><option value="" selected>All subnets</option>`) || strings.Contains(body, "<datalist") {
		t.Error("subnet filter is not a select with an All subnets default")
	}
	for _, p := range []string{"/hosts", "/vulns?view=findings"} {
		b := do(e, "GET", p+sep(p)+"subnet=10.2.0.0/24", viewer, nil).Body.String()
		if !strings.Contains(b, `<option value="10.2.0.0/24" selected>`) || strings.Contains(b, `<option value="10.1.0.0/24" selected>`) || strings.Contains(b, `<option value="" selected>`) {
			t.Errorf("%s: selected subnet option wrong", p)
		}
		// A custom CIDR that is not a seen network stays visible and selected.
		b = do(e, "GET", p+sep(p)+"subnet=192.168.0.0/16", viewer, nil).Body.String()
		if !strings.Contains(b, `<option value="192.168.0.0/16" selected>192.168.0.0/16</option>`) || !strings.Contains(b, `<option value="10.1.0.0/24">`) {
			t.Errorf("%s: custom CIDR not rendered as selected option", p)
		}
	}
	body = do(e, "GET", "/hosts?subnet=10.2.0.0/24", viewer, nil).Body.String()
	if !strings.Contains(body, `href="/hosts/mgmt1"`) || strings.Contains(body, `href="/hosts/dmz1"`) || !strings.Contains(body, `href="/hosts/noip"`) {
		t.Error("hosts subnet filter")
	}
	if w := do(e, "GET", "/hosts?subnet=x", viewer, nil); w.Code != http.StatusBadRequest {
		t.Errorf("bad subnet on /hosts: %d", w.Code)
	}
	body = do(e, "GET", "/hosts/mgmt1", viewer, nil).Body.String()
	if !strings.Contains(body, `<li><span class="k">IP</span><span class="mono">10.2.0.7, 2001:db8:1::7</span></li>`) {
		t.Error("host page lacks IPs")
	}
}

func TestParseSubnetAndNetworks(t *testing.T) {
	t.Parallel()
	p, err := parseSubnet(" 10.1.2.3/24 ")
	if err != nil || p != netip.MustParsePrefix("10.1.2.0/24") {
		t.Errorf("%v %v", p, err)
	}
	hs := []store.HostSummary{{IPs: []string{"10.1.0.5", "10.1.0.6", "2001:db8:1:2::5"}}, {IPs: []string{"10.0.9.1"}}}
	got := strings.Join(seenNetworks(hs), " ")
	if got != "10.0.9.0/24 10.1.0.0/24 2001:db8:1:2::/64" {
		t.Errorf("networks %s", got)
	}
}

func sep(p string) string {
	if strings.Contains(p, "?") {
		return "&"
	}
	return "?"
}
