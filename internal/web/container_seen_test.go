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

// A container finding shows a first-seen date on /vulns and on the CVE page; one that
// was already running when recording started says so.
func TestContainerFirstSeenShown(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	e.st.SetHistory(store.HistoryOptions{Enabled: true})
	ctx := context.Background()
	d := "sha256:" + strings.Repeat("a", 64)
	snap := store.HostSnapshot{Name: "web1", ZabbixID: "1", ContainersKnown: true, Containers: []inventory.Container{
		{Name: "app", ImageRef: "registry:5000/app:1", ImageDigest: d, State: "running", ScanRef: "registry:5000/app@" + d},
	}}
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{snap}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveImageScan(ctx, d, "registry:5000/app@"+d, "db", 0, []store.Finding{
		{Pkg: "musl", Installed: "1.1", VulnID: "CVE-2099-1", Severity: "CRITICAL", FixedVersion: "1.2", Status: "affected", Title: "c", AttackVector: "network", PrivRequired: "none", UserInteraction: "none", Impact: "code-exec", RemoteUnauth: true},
	}); err != nil {
		t.Fatal(err)
	}
	e.srv.vulnDB = func() vuln.DBStatus { return vuln.DBStatus{Present: true, UpdatedAt: time.Now()} }
	e.h = e.srv.Handler()
	for _, path := range []string{"/vulns?view=findings", "/cves/CVE-2099-1"} {
		b := do(e, "GET", path, viewer, nil).Body.String()
		i := strings.Index(b, "container app")
		if i < 0 {
			t.Fatalf("%s: no container row (CVE shown: %v) %.300s", path, strings.Contains(b, "CVE-2099-1"), b)
		}
		row := b[i : i+strings.Index(b[i:], "</tr>")]
		if strings.Contains(row, ">unknown<") || !strings.Contains(row, "already running when recording started") {
			t.Errorf("%s: first seen not shown as a lower bound: %s", path, row)
		}
	}
}

// The same date on the container rows of the host's Vulnerabilities tab.
func TestContainerFirstSeenOnHostFindingsTab(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	e.st.SetHistory(store.HistoryOptions{Enabled: true})
	ctx := context.Background()
	d := "sha256:" + strings.Repeat("a", 64)
	snap := store.HostSnapshot{Name: "web1", ZabbixID: "1", ContainersKnown: true, Containers: []inventory.Container{
		{Name: "app", ImageRef: "registry:5000/app:1", ImageDigest: d, State: "running", ScanRef: "registry:5000/app@" + d},
	}}
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{snap}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveImageScan(ctx, d, "registry:5000/app@"+d, "db", 0, []store.Finding{
		{Pkg: "musl", Installed: "1.1", VulnID: "CVE-2099-1", Severity: "CRITICAL", FixedVersion: "1.2", Status: "affected", Title: "c"},
	}); err != nil {
		t.Fatal(err)
	}
	b := do(e, "GET", "/hosts/web1/vulns", viewer, nil).Body.String()
	i := strings.Index(b, "CVE-2099-1")
	if i < 0 {
		t.Fatal("no container row")
	}
	row := b[i : i+strings.Index(b[i:], "</tr>")]
	if strings.Contains(row, ">unknown<") || !strings.Contains(row, "since recording started") {
		t.Errorf("first seen not shown as a lower bound: %s", row)
	}
}
