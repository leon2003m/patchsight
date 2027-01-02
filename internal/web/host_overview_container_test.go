package web

import (
	"context"
	"strings"
	"testing"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// A host with a few packages and many container images: the "Open CVEs" number of the
// overview includes the image findings (4983 on a real host with 545 of its own), and
// "What to do now" said nothing while 1712 of them had a fix. The overview must say that
// the fixable findings are in images and that a package update does not fix them.
func TestHostOverviewSeparatesContainerFindings(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	ctx := context.Background()
	d := "sha256:" + strings.Repeat("c", 64)
	ref := "registry.example.org/team/app:1"
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "ctrhost", ZabbixID: "5",
		Packages:        []inventory.Package{{Name: "bash", Version: "5", Arch: "amd64", SourceName: "bash", SourceVersion: "5"}},
		ContainersKnown: true, Containers: []inventory.Container{{Name: "app", ImageRef: ref, ImageDigest: d, State: "running", ScanRef: "registry.example.org/team/app@" + d}}}}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveScan(ctx, "ctrhost", "h", "db", []store.Finding{{Pkg: "bash", Installed: "5", VulnID: "CVE-2026-0900", Severity: "LOW", Status: "affected", Title: "own"}}); err != nil {
		t.Fatal(err)
	}
	var img []store.Finding
	for i, id := range []string{"CVE-2026-0901", "CVE-2026-0902", "CVE-2026-0903"} {
		f := store.Finding{Pkg: "musl", Installed: "1", VulnID: id, Severity: "HIGH", Status: "affected", Title: "img"}
		if i < 2 {
			f.FixedVersion, f.Status = "2", "fixed"
		}
		img = append(img, f)
	}
	if err := e.st.SaveImageScan(ctx, d, "registry.example.org/team/app@"+d, "db", 0, img); err != nil {
		t.Fatal(err)
	}
	b := getBody(t, e, viewer, "/hosts/ctrhost")
	for _, want := range []string{
		`<span class="of">2 with a fix</span>`,
		"3 in container images, 2 of them with a fix",
		"2 fixable findings are in container images.",
	} {
		if !strings.Contains(b, want) {
			t.Errorf("overview lacks %q", want)
		}
	}
}
