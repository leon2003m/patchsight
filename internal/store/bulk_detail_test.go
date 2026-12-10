package store

import (
	"context"
	"strings"
	"testing"

	"patchsight/internal/inventory"
)

// A kernel CVE sits on many binary packages of one source package (14 on a real
// host). The "Where" text of the bulk assess page must be break-able: with a
// comma and no space the cell cannot wrap and the table grows to 2000 pixels.
func TestBulkViewDetailCanWrap(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := open(t)
	ctrs := []inventory.Container{
		{Name: "web-1", ImageRef: repoNC + ":1", ImageDigest: dg("1"), State: "running", ScanRef: repoNC + "@" + dg("1")},
		{Name: "web-2", ImageRef: repoNC + ":1", ImageDigest: dg("1"), State: "running", ScanRef: repoNC + "@" + dg("1")},
	}
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "k1", ZabbixID: "1", ContainersKnown: true, Containers: ctrs}}); err != nil {
		t.Fatal(err)
	}
	var fs []Finding
	for _, n := range []string{"linux-headers-6.8.0-149", "linux-headers-6.8.0-149-generic", "linux-modules-6.8.0-149-generic", "linux-tools-6.8.0-149"} {
		fs = append(fs, Finding{Pkg: n, Installed: "6.8.0-149.149", VulnID: "CVE-1", Severity: "HIGH", Status: "affected", SourceName: "linux", SourceVersion: "6.8.0-149.149"})
	}
	if err := s.SaveScan(ctx, "k1", "h", "db", fs); err != nil {
		t.Fatal(err)
	}
	saveNC(t, s, dg("1"), "CVE-1")
	v, err := s.BulkViewScoped(ctx, AllScope, "CVE-1")
	if err != nil || len(v.Targets) != 2 {
		t.Fatalf("targets: %v %v", v.Targets, err)
	}
	for _, tg := range v.Targets {
		if !strings.Contains(tg.Detail, ", ") || strings.Contains(strings.ReplaceAll(tg.Detail, ", ", ""), ",") {
			t.Errorf("detail %q: every comma must be followed by a space", tg.Detail)
		}
	}
}
