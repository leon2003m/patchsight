package web

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
	"patchsight/internal/vuln"
)

func TestVulnsTypeFilter(t *testing.T) {
	e := setup(t, false)
	ctx := context.Background()
	type hostSpec struct{ name, container, machine, cve, label string }
	specs := []hostSpec{
		{"vm1", "none", "kvm", "CVE-2026-0001", "VM"},
		{"bm1", "none", "none", "CVE-2026-0002", "physical"},
		{"ct1", "lxc", "", "CVE-2026-0003", "Container host / system container (LXC, agent in a container)"},
		{"un1", "", "", "CVE-2026-0004", "unknown"},
	}
	no := false
	var snaps []store.HostSnapshot
	for i, s := range specs {
		snaps = append(snaps, store.HostSnapshot{Name: s.name, ZabbixID: string(rune('1' + i)), RebootRequired: &no, VirtContainer: s.container, VirtMachine: s.machine,
			OS:       inventory.OS{ID: "ubuntu", Version: "24.04"},
			Packages: []inventory.Package{{Name: "curl", Version: "1", Arch: "amd64", SourceName: "curl", SourceVersion: "1"}}})
	}
	if err := e.st.ReplaceSnapshot(ctx, snaps); err != nil {
		t.Fatal(err)
	}
	for _, s := range specs {
		f := store.Finding{Pkg: "curl", Installed: "1", FixedVersion: "2", VulnID: s.cve, Severity: "HIGH", Status: "fixed", Title: "curl bug",
			SourceName: "curl", SourceVersion: "1", AttackVector: "network", PrivRequired: "none", UserInteraction: "none", Impact: "code-exec"}
		if err := e.st.SaveScan(ctx, s.name, "h", "d", []store.Finding{f}); err != nil {
			t.Fatal(err)
		}
	}
	e.srv.vulnDB = func() vuln.DBStatus { return vuln.DBStatus{Present: true, UpdatedAt: time.Now()} }
	e.h = e.srv.Handler()

	for _, ty := range []string{"vm", "physical", "lxc", "unknown"} {
		for _, view := range []string{"view=findings", "view=cve"} {
			body := do(e, "GET", "/vulns?"+view+"&type="+ty, viewer, nil).Body.String()
			for _, s := range specs {
				want := map[string]string{"vm": "vm1", "physical": "bm1", "lxc": "ct1", "unknown": "un1"}[ty] == s.name
				if got := strings.Contains(body, s.cve); got != want {
					t.Errorf("type=%s %s: %s listed=%v, want %v", ty, view, s.cve, got, want)
				}
			}
		}
	}
	// docker: image findings only, so none of the host findings
	body := do(e, "GET", "/vulns?view=findings&type=docker", viewer, nil).Body.String()
	for _, s := range specs {
		if strings.Contains(body, s.cve) {
			t.Errorf("type=docker lists the host finding %s", s.cve)
		}
	}
	// the old location link keeps working, an unknown type is ignored
	if b := do(e, "GET", "/vulns?view=findings&location=host", viewer, nil).Body.String(); !strings.Contains(b, "CVE-2026-0001") || !strings.Contains(b, "CVE-2026-0004") {
		t.Error("location=host no longer lists the host findings")
	}
	if b := do(e, "GET", "/vulns?view=findings&type=bogus", viewer, nil).Body.String(); !strings.Contains(b, "CVE-2026-0001") || !strings.Contains(b, "CVE-2026-0003") {
		t.Error("an unknown type must not filter")
	}
	// the type wins over a conflicting location
	if b := do(e, "GET", "/vulns?view=findings&type=vm&location=container", viewer, nil).Body.String(); !strings.Contains(b, "CVE-2026-0001") {
		t.Error("type=vm with a conflicting location lists nothing")
	}
	// the selector is the first label of the filter form, in both forms
	page := do(e, "GET", "/vulns", viewer, nil).Body.String()
	errPage := do(e, "GET", "/vulns?subnet=bogus", viewer, nil).Body.String() // the other copy of the form (subnet error)
	for name, pg := range map[string]string{"page": page, "error page": errPage} {
		if n := strings.Count(pg, `<label>Type <select name="type">`); n != 1 {
			t.Errorf("%s: %d type selectors, want 1", name, n)
		}
		for _, form := range strings.Split(pg, `<form method="get" action="/vulns" class="filter inline">`)[1:] {
			if first := strings.Index(form, "<label>"); first < 0 || !strings.HasPrefix(form[first:], "<label>Type ") {
				t.Errorf("%s: Type is not the first label of the form: %.120s", name, form)
			}
		}
	}
	for _, o := range []string{"Container image (Docker/OCI)", "Container host / system container (LXC, agent in a container)", ">VM<", ">physical<", ">unknown<"} {
		if !strings.Contains(page, o) {
			t.Errorf("option %q missing", o)
		}
	}
	// the selection survives in the form and in the links
	if b := do(e, "GET", "/vulns?type=vm", viewer, nil).Body.String(); !strings.Contains(b, `<option value="vm" selected>`) || !strings.Contains(b, "type=vm") {
		t.Error("the chosen type is not kept")
	}
	// the type does not leak its implied location into the Location select, so Type=all
	// afterwards still lists container-host findings; the user's own location is kept
	for _, q := range []string{"/vulns?type=vm", "/vulns?type=docker", "/vulns?type=vm&view=findings"} {
		b := do(e, "GET", q, viewer, nil).Body.String()
		if strings.Contains(b, `<option value="host" selected>`) || strings.Contains(b, `<option value="container" selected>`) {
			t.Errorf("%s: the Location select shows the location the type implies", q)
		}
	}
	if b := do(e, "GET", "/vulns?type=vm&location=container", viewer, nil).Body.String(); !strings.Contains(b, `<option value="container" selected>`) {
		t.Error("the user's own location was dropped")
	}
	// host list and host page show the type
	hosts := do(e, "GET", "/hosts", viewer, nil).Body.String()
	for _, s := range specs {
		cell := s.label
		if strings.HasPrefix(cell, "Container host") {
			cell = "LXC container" // the table cell is short, the full label is its tooltip
		}
		if !strings.Contains(hosts, ">"+cell+"</td>") {
			t.Errorf("/hosts lacks type %q", s.label)
		}
	}
	if hp := do(e, "GET", "/hosts/vm1", viewer, nil).Body.String(); !strings.Contains(hp, `<span class="k">Type</span>VM`) {
		t.Error("host page lacks the type")
	}
}

var findingTotalRE = regexp.MustCompile(`inventory: (\d+) findings`)

// the count of the CVE view header: "n of m CVEs (k findings)"
var cveCountRE = regexp.MustCompile(`(\d+) CVEs? and (\d+) findings? match`)

// With a type or a location filter the list shows only the findings of that
// filter (a filtered page is a drill-down: no funnel).
func TestVulnsFunnelFollowsTypeFilter(t *testing.T) {
	e := setup(t, false)
	ctx := context.Background()
	no := false
	var snaps []store.HostSnapshot
	for i, s := range [][3]string{{"vm1", "none", "kvm"}, {"vm2", "none", "kvm"}, {"bm1", "none", "none"}} {
		snaps = append(snaps, store.HostSnapshot{Name: s[0], ZabbixID: string(rune('1' + i)), RebootRequired: &no, VirtContainer: s[1], VirtMachine: s[2],
			OS:       inventory.OS{ID: "ubuntu", Version: "24.04"},
			Packages: []inventory.Package{{Name: "curl", Version: "1", Arch: "amd64", SourceName: "curl", SourceVersion: "1"}}})
	}
	// vm1 runs a container whose image has one HIGH finding with a fix
	dig := "sha256:" + strings.Repeat("a", 64)
	snaps[0].ContainersKnown = true
	snaps[0].Containers = []inventory.Container{{Name: "web", ImageRef: "r/web:1", ImageDigest: dig, ScanRef: "r/web@" + dig, State: "running"}}
	if err := e.st.ReplaceSnapshot(ctx, snaps); err != nil {
		t.Fatal(err)
	}
	high := func(id string) store.Finding {
		return store.Finding{Pkg: "curl", Installed: "1", FixedVersion: "2", VulnID: id, Severity: "HIGH", Status: "fixed", Title: "curl bug",
			SourceName: "curl", SourceVersion: "1", AttackVector: "local", PrivRequired: "low", UserInteraction: "none", Impact: "privesc"}
	}
	for i, h := range []string{"vm1", "vm2", "bm1"} {
		if err := e.st.SaveScan(ctx, h, "h", "d", []store.Finding{high("CVE-2026-000" + string(rune('1'+i)))}); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.st.SaveImageScan(ctx, dig, "r/web@"+dig, "db", 0, []store.Finding{high("CVE-2026-0009")}); err != nil {
		t.Fatal(err)
	}
	e.srv.vulnDB = func() vuln.DBStatus { return vuln.DBStatus{Present: true, UpdatedAt: time.Now()} }
	e.h = e.srv.Handler()
	for path, want := range map[string]string{
		"/vulns":                            "4", // three hosts and the container
		"/vulns?type=vm":                    "2", // the host findings of the two VMs, not the container on vm1
		"/vulns?type=physical":              "1",
		"/vulns?type=docker":                "1",
		"/vulns?location=host":              "3",
		"/vulns?location=container":         "1",
		"/vulns?type=vm&host=vm1":           "1",
		"/vulns?type=vm&priority=now":       "0", // the priority narrows the list: the HIGH findings are not Immediate
		"/vulns?type=lxc":                   "0",
		"/vulns?type=vm&location=container": "2", // the type wins
	} {
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		b := vulnsBody(e, path+sep+"severity=HIGH&fix=available")
		if m := cveCountRE.FindStringSubmatch(b); m == nil || m[2] != want {
			t.Errorf("%s: lists %v HIGH findings with a fix, want %s", path, m, want)
		}
	}
}
