package store

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"patchsight/internal/inventory"
)

func dg(c string) string { return "sha256:" + strings.Repeat(c, 64) }

func ctrOf(name, ref, digest, compose string) inventory.Container {
	c := inventory.Container{Name: name, ImageRef: ref, ImageDigest: digest, ComposeProject: compose, State: "running"}
	if digest != "" {
		c.ScanRef = "reg/x@" + digest
	} else {
		c.SkipReason = "no registry digest"
	}
	return c
}

func TestImageRepo(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"nginx:1.25": "nginx", "reg:5000/app:1": "reg:5000/app", "reg:5000/app": "reg:5000/app",
		"a/b@sha256:abc": "a/b", "a/b:1@sha256:abc": "a/b", "": "(unknown image)",
	} {
		if got := ImageRepo(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestContainerInventoryScoped(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	err := s.ReplaceSnapshot(ctx, []HostSnapshot{
		{Name: "a1", ZabbixID: "1", TenantID: "a", ContainersKnown: true, Containers: []inventory.Container{
			ctrOf("web", "nginx:1.25", dg("1"), "shop"), ctrOf("local", "mine:dev", "", "")}},
		{Name: "a2", ZabbixID: "2", TenantID: "a", ContainersKnown: true, Containers: []inventory.Container{ctrOf("web", "nginx:1.26", dg("2"), "shop")}},
		{Name: "b1", ZabbixID: "3", TenantID: "b", ContainersKnown: true, Containers: []inventory.Container{ctrOf("bweb", "bonly:1", dg("3"), "")}},
		{Name: "a3", ZabbixID: "4", TenantID: "a", Containers: []inventory.Container{ctrOf("x", "hidden:1", dg("4"), "")}}, // docker item unknown
		{Name: "a4", ZabbixID: "5", TenantID: "a", ContainersKnown: true, Stale: []string{keyDocker}, Containers: []inventory.Container{ctrOf("y", "stale:1", dg("5"), "")}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveImageScan(ctx, dg("1"), "reg/x@"+dg("1"), "db", 0, []Finding{
		{Pkg: "p", Installed: "1", VulnID: "CVE-1", Severity: "CRITICAL", Status: "affected"},
		{Pkg: "p", Installed: "1", VulnID: "CVE-2", Severity: "LOW", Status: "affected"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveImageScanFailure(ctx, dg("2"), "reg/x@"+dg("2"), "boom"); err != nil {
		t.Fatal(err)
	}
	inv, err := s.ContainerInventoryScoped(ctx, TenantScope("a"), ContainerFilter{Query: "NGINX"})
	if err != nil {
		t.Fatal(err)
	}
	// a3 and a4 have no current list but rows (a last known list): they are shown, counted as stale hosts
	if inv.Total != 1 || inv.Hosts != 4 || inv.NoDockerHosts != 0 || inv.StaleHosts != 2 {
		t.Fatalf("%+v", inv)
	}
	for _, q := range []string{"hidden", "stale"} {
		hid, err := s.ContainerInventoryScoped(ctx, TenantScope("a"), ContainerFilter{Query: q})
		if err != nil || hid.Total != 1 || hid.Images[0].Refs[0].StaleContainers != 1 || hid.Images[0].Refs[0].Uses[0].StaleSince == "" {
			t.Errorf("%s: the container of a host without a current list must be shown as last known: %+v %v", q, hid, err)
		}
	}
	img := inv.Images[0]
	if img.Repo != "nginx" || img.Digests != 2 || img.Hosts != 2 || len(img.Refs) != 2 {
		t.Fatalf("image: %+v", img)
	}
	r1, r2 := img.Refs[0], img.Refs[1] // ordered by ref: 1.25, 1.26
	if r1.Scan != ImageScanned || r1.Total != 2 || r1.Severities.Critical != 1 || r1.Severities.Low != 1 {
		t.Errorf("scanned ref: %+v", r1)
	}
	if r2.Scan != ImageFailed || r2.Reason != "boom" || r2.Total != 0 {
		t.Errorf("failed ref must be not-scanned: %+v", r2)
	}
	// compose project search, and the locally built image is shown as skipped
	if r, _ := s.ContainerInventoryScoped(ctx, TenantScope("a"), ContainerFilter{Query: "shop"}); r.Total != 1 {
		t.Errorf("compose search: %d", r.Total)
	}
	r, _ := s.ContainerInventoryScoped(ctx, TenantScope("a"), ContainerFilter{Query: "mine"})
	if r.Total != 1 || r.Images[0].Refs[0].Scan != ImageSkipped || r.Images[0].Refs[0].Reason == "" {
		t.Errorf("skipped image: %+v", r.Images)
	}
	// the other tenant never shows
	for _, q := range []string{"bonly"} {
		if r, _ := s.ContainerInventoryScoped(ctx, TenantScope("a"), ContainerFilter{Query: q}); r.Total != 0 {
			t.Errorf("%s listed for tenant a", q)
		}
	}
	if r, _ := s.ContainerInventoryScoped(ctx, AllScope, ContainerFilter{Query: "bonly"}); r.Total != 1 {
		t.Error("global scope misses bonly")
	}
	for _, sc := range []Scope{{}, TenantScope("zzz")} {
		if r, _ := s.ContainerInventoryScoped(ctx, sc, ContainerFilter{}); r.Total != 0 || r.Hosts != 0 {
			t.Errorf("%+v sees %+v", sc, r)
		}
	}
}

func TestContainerInventoryBounds(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	var snaps []HostSnapshot
	for i := 0; i < MaxContainerUses+5; i++ {
		cs := []inventory.Container{ctrOf(fmt.Sprintf("c%d", i), "common:1", dg("a"), "")}
		for j := 0; j < 1; j++ {
			cs = append(cs, ctrOf("u", fmt.Sprintf("img%03d:1", i), "", ""))
		}
		snaps = append(snaps, HostSnapshot{Name: fmt.Sprintf("h%03d", i), ZabbixID: fmt.Sprint(i), TenantID: "a", ContainersKnown: true, Containers: cs})
	}
	if err := s.ReplaceSnapshot(ctx, snaps); err != nil {
		t.Fatal(err)
	}
	inv, _ := s.ContainerInventoryScoped(ctx, AllScope, ContainerFilter{})
	if len(inv.Images) != MaxContainerImagesPage || inv.Total != MaxContainerUses+5+1 {
		t.Errorf("page: %d images, total %d", len(inv.Images), inv.Total)
	}
	p2, _ := s.ContainerInventoryScoped(ctx, AllScope, ContainerFilter{Offset: MaxContainerImagesPage})
	if len(p2.Images) == 0 || p2.Images[0].Repo <= inv.Images[len(inv.Images)-1].Repo {
		t.Error("paging does not continue")
	}
	c, _ := s.ContainerInventoryScoped(ctx, AllScope, ContainerFilter{Query: "common"})
	ref := c.Images[0].Refs[0]
	if ref.Containers != MaxContainerUses+5 || len(ref.Uses) != MaxContainerUses {
		t.Errorf("uses cap: %d %d", ref.Containers, len(ref.Uses))
	}
}
