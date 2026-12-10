package web

import (
	"context"
	"strings"
	"testing"

	"patchsight/internal/images"
	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

func TestContainersSection(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	ctx := context.Background()
	// Docker item not delivered (the snapshot of setup has a container but no known list): the containers
	// are shown as a last known list, never as an empty table and never as a current list.
	body := do(e, "GET", "/hosts/web1/containers", viewer, nil).Body.String()
	if !strings.Contains(body, `<h2>Containers</h2><span class="cnt">1 on this host</span>`) || !strings.Contains(body, "Last known list") {
		t.Errorf("unknown docker state not shown:\n%s", body)
	}

	d := "sha256:" + strings.Repeat("e", 64)
	snap := store.HostSnapshot{Name: "web1", ZabbixID: "1", ContainersKnown: true, Containers: []inventory.Container{
		{Name: "app", ImageRef: "registry:5000/app:1", ImageDigest: d, ComposeProject: "demo", State: "running", ScanRef: "registry:5000/app@" + d},
		{Name: "<b>local</b>", ImageRef: "x:dev", State: "running", SkipReason: images.ReasonNoDigest},
		{Name: "waiting", ImageRef: "registry:5000/w:1", ImageDigest: "sha256:" + strings.Repeat("f", 64), State: "running",
			ScanRef: "registry:5000/w@sha256:" + strings.Repeat("f", 64)},
	}}
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{snap}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveImageScan(ctx, d, "registry:5000/app@"+d, "db", 0, []store.Finding{
		{Pkg: "musl", Installed: "1.1", VulnID: "CVE-2099-1", Severity: "CRITICAL", FixedVersion: "1.2", Status: "fixed", Title: "<script>x</script>", URL: "https://example.invalid/cve"},
	}); err != nil {
		t.Fatal(err)
	}
	body = do(e, "GET", "/hosts/web1/containers", viewer, nil).Body.String()
	for _, want := range []string{`<h2>Containers</h2><span class="cnt">3 on this host</span>`, "&lt;b&gt;local&lt;/b&gt;", "not scanned", "no registry digest",
		"waiting for the first scan", "update the image by hand", `href="/hosts/web1/vulns?source=container:app"`, "<b>1</b> critical"} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	// the findings of the container are rows of the Vulnerabilities tab
	if vb := do(e, "GET", "/hosts/web1/vulns?source=container:app", viewer, nil).Body.String(); !strings.Contains(vb, "CVE-2099-1") || !strings.Contains(vb, "musl") || !strings.Contains(vb, "Container app") {
		t.Errorf("container finding missing on the vulns tab:\n%s", vb)
	}
	for _, bad := range []string{"<b>local</b>", "<script>x</script>"} {
		if strings.Contains(body, bad) {
			t.Errorf("unescaped %q", bad)
		}
	}
	// An unscanned container is never rendered with a zero count.
	i := strings.Index(body, "&lt;b&gt;local")
	row := body[i : i+strings.Index(body[i:], "</tr>")]
	if strings.Contains(row, "<b>0</b>") || strings.Contains(row, ">0<") {
		t.Errorf("not-scanned row shows counts: %s", row)
	}
}
