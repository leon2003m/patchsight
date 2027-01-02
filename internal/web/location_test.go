package web

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
	"patchsight/internal/vuln"
)

func locationEnv(t *testing.T) *env {
	t.Helper()
	e := setup(t, false)
	ctx := context.Background()
	d := "sha256:" + strings.Repeat("a", 64)
	w := "sha256:" + strings.Repeat("b", 64)
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{{
		Name: "web1", ZabbixID: "1", ContainersKnown: true,
		Containers: []inventory.Container{
			{Name: "shop", ImageRef: "registry:5000/shop:1", ImageDigest: d, ComposeProject: "demo", State: "running", ScanRef: "registry:5000/shop@" + d},
			{Name: "waiting", ImageRef: "registry:5000/w:1", ImageDigest: w, State: "running", ScanRef: "registry:5000/w@" + w},
			{Name: "local", ImageRef: "x:dev", State: "running", SkipReason: "no registry digest"},
		},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveScan(ctx, "web1", "h", "db", []store.Finding{
		{Pkg: "bash", Installed: "5", VulnID: "CVE-2026-H1", Severity: "LOW", Status: "affected", Title: "host thing",
			AttackVector: "local", PrivRequired: "low", UserInteraction: "none", Impact: "dos"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveImageScan(ctx, d, "registry:5000/shop@"+d, "db", 0, []store.Finding{
		{Pkg: "musl", Installed: "1", VulnID: "CVE-2026-C1", Severity: "CRITICAL", Status: "affected", Title: "container rce",
			AttackVector: "network", PrivRequired: "none", UserInteraction: "none", Impact: "code-exec", RemoteUnauth: true},
	}); err != nil {
		t.Fatal(err)
	}
	// C1 has no fix: it is "now" only because it is on the KEV catalogue (else it would be "watch")
	if err := e.st.ReplaceKEV(ctx, []store.KEVRow{{CVE: "CVE-2026-C1", DateAdded: "2026-01-01"}}, "2026-01-01"); err != nil {
		t.Fatal(err)
	}
	e.srv.vulnDB = func() vuln.DBStatus { return vuln.DBStatus{Present: true, UpdatedAt: time.Now()} }
	e.h = e.srv.Handler()
	return e
}

func TestVulnsListsHostAndContainerFindings(t *testing.T) {
	t.Parallel()
	e := locationEnv(t)
	body := vulnsBody(e, "/vulns?view=findings")
	for _, want := range []string{"<th>Priority</th>", "<th>Host and location</th>", "host package", "container shop",
		"registry:5000/shop:1", "compose demo", "CVE-2026-H1", "CVE-2026-C1", "Now", "Plan",
		"No fix yet, but the CVE is exploited (CISA KEV): shut down or isolate the service", "2 container(s)", "not scanned"} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	// Now first.
	if strings.Index(body, "CVE-2026-C1") > strings.Index(body, "CVE-2026-H1") {
		t.Error("priority order: now must come first")
	}
	body = do(e, "GET", "/vulns?view=findings&location=host", viewer, nil).Body.String()
	if !strings.Contains(body, "CVE-2026-H1") || strings.Contains(body, "CVE-2026-C1") {
		t.Error("location=host")
	}
	body = do(e, "GET", "/vulns?view=findings&location=container", viewer, nil).Body.String()
	if strings.Contains(body, "CVE-2026-H1") || !strings.Contains(body, "CVE-2026-C1") {
		t.Error("location=container")
	}
	body = do(e, "GET", "/vulns?view=findings&priority=plan", viewer, nil).Body.String()
	if !strings.Contains(body, "CVE-2026-H1") || strings.Contains(body, "CVE-2026-C1") {
		t.Error("priority=plan")
	}
	// Bad values are ignored, not an error.
	if w := do(e, "GET", "/vulns?view=findings&location=x&priority=y", viewer, nil); w.Code != 200 || !strings.Contains(w.Body.String(), "CVE-2026-C1") {
		t.Errorf("bad filter values: %d", w.Code)
	}
}

func TestHostAndProposalPagesShowPriority(t *testing.T) {
	t.Parallel()
	e := locationEnv(t)
	body := do(e, "GET", "/hosts/web1/vulns", viewer, nil).Body.String()
	if !strings.Contains(body, `<a class="sortlink"`) || !strings.Contains(body, `prio prio-now`) || !strings.Contains(body, "Container shop") {
		t.Errorf("host findings tab: no priority column or priority in container CVEs")
	}
	ctx := context.Background()
	if err := e.st.SaveScan(ctx, "web1", "h2", "db", []store.Finding{
		{Pkg: "bash", Installed: "5", VulnID: "CVE-2026-P1", Severity: "HIGH", FixedVersion: "6", Status: "fixed", Title: "t",
			AttackVector: "network", PrivRequired: "none", UserInteraction: "none", Impact: "code-exec", RemoteUnauth: true},
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SyncProposals(ctx, "web1", ""); err != nil {
		t.Fatal(err)
	}
	ps, err := e.st.ListProposals(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 1 {
		t.Fatalf("%+v", ps)
	}
	body = do(e, "GET", "/proposals", viewer, nil).Body.String()
	if !strings.Contains(body, `>Priority</a></th>`) || !strings.Contains(body, `<span class="prio prio-now">Now</span>`) {
		t.Errorf("proposals list: %s", body)
	}
	body = do(e, "GET", store.ProposalPath(ps[0].ID), viewer, nil).Body.String()
	for _, want := range []string{"<th>Priority</th>", "<th>Attack vector</th>", "REMOTE, NO LOGIN", "code execution", `<span class="prio prio-now">Now</span>`} {
		if !strings.Contains(body, want) {
			t.Errorf("proposal page lacks %q", want)
		}
	}
}
