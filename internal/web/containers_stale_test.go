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

// A host whose container list is not reported: every page keeps its last known containers and says so.
func TestStaleContainerListIsShownEverywhere(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	ctx := context.Background()
	d := "sha256:" + strings.Repeat("a", 64)
	ctr := inventory.Container{Name: "shop", ImageRef: "reg/shop:1", ImageDigest: d, State: "running", ScanRef: "reg/shop@" + d}
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "web1", ZabbixID: "1", ContainersKnown: true, Containers: []inventory.Container{ctr}}}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveScan(ctx, "web1", "h", "db", []store.Finding{{Pkg: "bash", Installed: "5", VulnID: "CVE-2026-H1", Severity: "LOW", Status: "affected"}}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveImageScan(ctx, d, "reg/shop@"+d, "db", 0, []store.Finding{
		{Pkg: "musl", Installed: "1", VulnID: "CVE-2026-C1", Severity: "CRITICAL", Status: "affected", FixedVersion: "2"}}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "web1", ZabbixID: "1"}}); err != nil { // the list is not reported
		t.Fatal(err)
	}
	e.srv.vulnDB = func() vuln.DBStatus { return vuln.DBStatus{Present: true, UpdatedAt: time.Now()} }
	e.h = e.srv.Handler()
	get := func(path string) string { return do(e, "GET", path, viewer, nil).Body.String() }

	hosts := get("/hosts")
	if !strings.Contains(hosts, "+ <a") || !strings.Contains(hosts, "container list not reported since") {
		t.Errorf("host list: the findings of the last known containers are not counted or the Data column does not say why")
	}
	for path, want := range map[string][]string{
		"/hosts/web1":            {"Container list not reported since", "last known"},
		"/hosts/web1/containers": {"Last known list", "last known", "shop"},
		"/containers":            {"1 host(s) have not reported a container list recently", "1 last known", "last known, list not reported since"},
		"/hosts":                 {"incomplete"},
	} {
		body := get(path)
		for _, w := range want {
			if !strings.Contains(body, w) {
				t.Errorf("%s lacks %q", path, w)
			}
		}
	}
	if b := get("/hosts/web1/vulns"); !strings.Contains(b, "CVE-2026-C1") {
		t.Error("the finding of a last known container is not listed on the host findings tab")
	}
	if b := get("/vulns?view=findings"); !strings.Contains(b, "CVE-2026-C1") {
		t.Error("the finding of a last known container is not listed on /vulns")
	}
	for _, p := range []string{"/hosts", "/vulns"} {
		if b := get(p); !strings.Contains(b, "has not reported a container list") {
			t.Errorf("%s: the configuration warnings do not name the host without a container list", p)
		}
	}
}
