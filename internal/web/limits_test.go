package web

import (
	"context"
	"strings"
	"testing"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

func TestScanLimitsBannerAndMarker(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	ctx := context.Background()
	snap := []store.HostSnapshot{{Name: "web1", ZabbixID: "1",
		Origin: &inventory.Origins{Known: true}, Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{},
		ContainersKnown: true, Lang: &inventory.LangScan{Truncated: true}}}
	if err := e.st.ReplaceSnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveScanLimits(ctx, "web1", "h", "db", nil, true, []string{store.LimitOSEOL, store.LimitFindingsRejected}); err != nil {
		t.Fatal(err)
	}
	body := do(e, "GET", "/hosts/web1", viewer, nil).Body.String()
	for _, want := range []string{"<code>os-eol</code>", "<code>findings-rejected</code>", "<code>lang-truncated</code>",
		"end of life", "failed validation", "not fully covered"} {
		if !strings.Contains(body, want) {
			t.Errorf("host page lacks %q", want)
		}
	}
	list := do(e, "GET", "/hosts", viewer, nil).Body.String()
	if !strings.Contains(list, ">incomplete<") || !strings.Contains(list, "the scan could not judge everything") {
		t.Errorf("host list:\n%s", list)
	}
	// A host without limits shows no banner.
	if err := e.st.SaveScanLimits(ctx, "web1", "h2", "db", nil, true, nil); err != nil {
		t.Fatal(err)
	}
	snap[0].Lang = &inventory.LangScan{}
	_ = e.st.ReplaceSnapshot(ctx, snap)
	if body := do(e, "GET", "/hosts/web1", viewer, nil).Body.String(); strings.Contains(body, "could not judge everything") {
		t.Error("banner without a limit")
	}
}

func TestLimitedContainerRow(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	ctx := context.Background()
	d := "sha256:" + strings.Repeat("a", 64)
	snap := store.HostSnapshot{Name: "web1", ZabbixID: "1", ContainersKnown: true, Containers: []inventory.Container{
		{Name: "old", ImageRef: "registry:5000/old:1", ImageDigest: d, State: "running", ScanRef: "registry:5000/old@" + d}}}
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{snap}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveImageScanLimits(ctx, d, "registry:5000/old@"+d, "db", 0, []store.Finding{
		{Pkg: "musl", Installed: "1.1", VulnID: "CVE-2099-1", Severity: "HIGH", Status: "affected"}}, []string{store.LimitOSEOL}); err != nil {
		t.Fatal(err)
	}
	body := do(e, "GET", "/hosts/web1/containers", viewer, nil).Body.String()
	for _, want := range []string{"not covered", "<code>os-eol</code>", "end of life", `source=container:old&amp;severity=HIGH`} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if vb := do(e, "GET", "/hosts/web1/vulns?source=container:old", viewer, nil).Body.String(); !strings.Contains(vb, "CVE-2099-1") {
		t.Error("the findings of the limited image are not listed")
	}
	if strings.Contains(body, ">scanned<") {
		t.Error("limited image shown as plain scanned")
	}
}

// A failed scan (trivy output cap, timeout, killed) shows on the host page: the host has no scan.
func TestFailedScanShowsOnHostPage(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	ctx := context.Background()
	page := func() string { return do(e, "GET", "/hosts/web1", viewer, nil).Body.String() }
	if strings.Contains(page(), "vulnerability scan failed") {
		t.Fatal("banner without a failure")
	}
	if err := e.st.SaveScanFailure(ctx, "web1", "trivy was killed by signal \"killed\" (out of memory? <b>x</b>)"); err != nil {
		t.Fatal(err)
	}
	body := page()
	for _, want := range []string{"last vulnerability scan failed", "no vulnerability scan at all", "not covered", "out of memory? &lt;b&gt;x&lt;/b&gt;"} {
		if !strings.Contains(body, want) {
			t.Errorf("host page lacks %q", want)
		}
	}
	// After a good scan, later failures say the findings are old.
	if err := e.st.SaveScanLimits(ctx, "web1", "h", "db", nil, true, nil); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveScanFailure(ctx, "web1", "trivy timed out after 2m0s"); err != nil {
		t.Fatal(err)
	}
	if body = page(); !strings.Contains(body, "earlier scan") || strings.Contains(body, "no vulnerability scan at all") {
		t.Error("failure after a good scan not described")
	}
}
