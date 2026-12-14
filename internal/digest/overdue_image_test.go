package digest

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// imageOverdueStore has two hosts of two tenants. Each runs one image with a fix; the image of "web1" has
// two findings, the image of "db1" has one. All three are 10 days past the act-now limit.
func imageOverdueStore(t *testing.T) (*store.Store, time.Time) {
	t.Helper()
	t0 := time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)
	st := openStore(t)
	st.SetHistory(store.HistoryOptions{Enabled: true})
	st.SetClock(func() time.Time { return t0 })
	ctx := context.Background()
	dg1, dg2 := "sha256:"+strings.Repeat("1", 64), "sha256:"+strings.Repeat("2", 64)
	run := func(name, dg string) inventory.Container {
		return inventory.Container{Name: name, ImageRef: "r/" + name + ":1", ImageDigest: dg, State: "running", ScanRef: "r/" + name + "@" + dg}
	}
	err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{
		{Name: "web1", ZabbixID: "1", TenantID: "t1", ContainersKnown: true, Containers: []inventory.Container{run("web", dg1)}},
		{Name: "db1", ZabbixID: "2", TenantID: "t2", ContainersKnown: true, Containers: []inventory.Container{run("db", dg2)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	fnd := func(id, pkg string) store.Finding {
		return store.Finding{Pkg: pkg, Installed: "1", VulnID: id, Severity: "CRITICAL", FixedVersion: "2", Status: "affected", Title: "image bug",
			AttackVector: store.VecNetwork, PrivRequired: store.PrivNone, Impact: store.ImpactCodeExec}
	}
	if err := st.SaveImageScanLimits(ctx, dg1, "r/web@"+dg1, "db", 0, []store.Finding{fnd("CVE-2026-0101", "liba"), fnd("CVE-2026-0102", "libb")}, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveImageScanLimits(ctx, dg2, "r/db@"+dg2, "db", 0, []store.Finding{fnd("CVE-2026-0103", "libc")}, nil); err != nil {
		t.Fatal(err)
	}
	now := t0.AddDate(0, 0, 17)
	st.SetClock(func() time.Time { return now })
	return st, now
}

func TestOverdueSectionImages(t *testing.T) {
	st, now := imageOverdueStore(t)
	ctx := context.Background()
	d, err := Build(ctx, st, now, -1, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, body := d.Render("https://ps.example"); strings.Contains(body, "OVERDUE") || strings.Contains(body, "image findings") {
		t.Error("the overdue section is in the mail while the SLA clock is off")
	}
	if err := d.AddOverdue(ctx, st, [3]int{7, 30, 90}, 2); err != nil {
		t.Fatal(err)
	}
	_, body := d.Render("https://ps.example")
	for _, want := range []string{"Host findings:", "No fixable finding is past its SLA limit",
		"Container image findings", "3 image findings with a fix are past their SLA limit: 3 act-now (7 days)",
		"in r/web, package liba (act-now, 10 days over) https://ps.example/cves/CVE-2026-0101",
		"... and 1 more image findings: https://ps.example/fix/overdue?source=images"} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %q:\n%s", want, body)
		}
	}
}

func TestOverdueSectionImagesTenantScope(t *testing.T) {
	st, now := imageOverdueStore(t)
	ctx := context.Background()
	d, err := Build(ctx, st, now, -1, 5)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.AddOverdueScoped(ctx, st, store.TenantScope("t2"), [3]int{7, 30, 90}, 5); err != nil {
		t.Fatal(err)
	}
	_, body := d.Render("https://ps.example")
	body = body[strings.Index(body, "OVERDUE"):] // the other parts of Build read all tenants
	if !strings.Contains(body, "1 image findings with a fix") || !strings.Contains(body, "CVE-2026-0103") || strings.Contains(body, "CVE-2026-0101") {
		t.Errorf("tenant t2 sees the wrong image findings:\n%s", body)
	}
	if err := d.AddOverdueScoped(ctx, st, store.TenantScope("none"), [3]int{7, 30, 90}, 5); err != nil {
		t.Fatal(err)
	}
	if _, body := d.Render("https://ps.example"); !strings.Contains(body, "No fixable image finding") {
		t.Errorf("empty scope:\n%s", body)
	}
}
