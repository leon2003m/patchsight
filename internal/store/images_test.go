package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

const (
	digA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	digB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func ctr(name, digest, ref, skip string) inventory.Container {
	c := inventory.Container{Name: name, ImageRef: "r/" + name + ":1", ImageDigest: digest, State: "running", SkipReason: skip}
	if ref != "" {
		c.ScanRef = ref + "@" + digest
	}
	return c
}

func TestContainerScanStates(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	ctx := context.Background()
	snap := HostSnapshot{
		Name: "a", ZabbixID: "1", PackagesAt: e.s.now(), ContainersKnown: true, Lang: &inventory.LangScan{GeneratedAt: e.s.now()},
		Origin: &inventory.Origins{Known: true}, Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{},
		Containers: []inventory.Container{
			ctr("scanned", digA, "r/scanned", ""),
			ctr("twin", digA, "r/scanned", ""), // same digest, scanned once
			ctr("pending", digB, "r/pending", ""),
			ctr("local", "", "", "no registry digest"),
			ctr("foreign", digB, "", "registry not allowed"),
		},
	}
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{snap, {Name: "b", ZabbixID: "2"}}); err != nil {
		t.Fatal(err)
	}
	e.scan(t, "a") // host OS scan clean: a real zero for the host itself

	// Before any image scan: nothing is clean, everything counts as not covered.
	hs, _ := e.s.HostStatus(ctx)
	if hs[0].ContainersNotScanned != 5 || hs[0].NotCovered() != 5 || hs[0].CoverageState != StateOK {
		t.Errorf("before: %+v", hs[0])
	}
	// Host b did not deliver the docker item: unknown, not "no containers".
	if hs[1].DockerState != StateUnknown || hs[1].CoverageState != StateUnknown || hs[1].NotCovered() != 0 {
		t.Errorf("b: %+v", hs[1])
	}
	tg, err := e.s.ImageTargets(ctx)
	if err != nil || len(tg) != 2 || tg[0].Known {
		t.Fatalf("targets %+v %v", tg, err)
	}

	if err := e.s.SaveImageScan(ctx, digA, "r/scanned@"+digA, "db1", 1, []Finding{
		fnd("CVE-1", "CRITICAL", "2"), fnd("CVE-2", "HIGH", ""), fnd("CVE-3", "LOW", ""),
	}); err != nil {
		t.Fatal(err)
	}
	d, _, _ := e.s.GetHost(ctx, "a")
	by := map[string]ContainerView{}
	for _, v := range d.ContainerViews {
		by[v.Name] = v
	}
	if v := by["scanned"]; v.Scan != ImageScanned || v.Total != 3 || v.Severities != (Severities{Critical: 1, High: 1, Low: 1}) ||
		len(v.Findings) != 3 || v.Findings[0].VulnID != "CVE-1" || v.Rejected != 1 {
		t.Errorf("scanned: %+v", v)
	}
	if v := by["twin"]; v.Scan != ImageScanned || v.Total != 3 {
		t.Errorf("twin: %+v", v)
	}
	if v := by["pending"]; v.Scan != ImagePending || v.Total != 0 || v.Reason == "" {
		t.Errorf("pending: %+v", v)
	}
	if v := by["local"]; v.Scan != ImageSkipped || v.Reason != "no registry digest" {
		t.Errorf("local: %+v", v)
	}
	if v := by["foreign"]; v.Scan != ImageSkipped || v.Reason != "registry not allowed" {
		t.Errorf("foreign: %+v", v)
	}
	hs, _ = e.s.HostStatus(ctx)
	// Container findings count per container: twin counts as well.
	if hs[0].ContainersNotScanned != 3 || *hs[0].Findings != (Severities{Critical: 2, High: 2, Low: 2}) {
		t.Errorf("after scan: %+v %+v", hs[0], hs[0].Findings)
	}
	if h, _ := e.s.ListHosts(ctx); h[0].ContainersNotScanned != 3 || h[0].NotCovered() != 3 {
		t.Errorf("host list: %+v", h[0])
	}

	// Failure: the image counts as not scanned again, its old findings are not shown or counted.
	e.advance(time.Hour)
	if err := e.s.SaveImageScanFailure(ctx, digA, "r/scanned@"+digA, strings.Repeat("x", 500)); err != nil {
		t.Fatal(err)
	}
	d, _, _ = e.s.GetHost(ctx, "a")
	for _, v := range d.ContainerViews {
		if v.Name == "twin" && (v.Scan != ImageFailed || len(v.Reason) != 300 || len(v.Findings) != 0) {
			t.Errorf("failed: %+v", v)
		}
	}
	hs, _ = e.s.HostStatus(ctx)
	if hs[0].ContainersNotScanned != 5 || *hs[0].Findings != (Severities{}) {
		t.Errorf("after failure: %+v %+v", hs[0], hs[0].Findings)
	}
	tg, _ = e.s.ImageTargets(ctx)
	if tg[0].Digest != digB || !tg[1].Known || tg[1].OK {
		t.Errorf("targets after failure: %+v", tg)
	}

	// An image that no container uses any more is pruned together with its findings.
	if err := e.s.SaveImageScan(ctx, digA, "r/scanned@"+digA, "db2", 0, []Finding{fnd("CVE-9", "LOW", "")}); err != nil {
		t.Fatal(err)
	}
	snap.Containers = snap.Containers[3:]
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{snap}); err != nil {
		t.Fatal(err)
	}
	if err := e.s.PruneImages(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := e.s.db.QueryRow(`SELECT (SELECT COUNT(*) FROM image_scans)+(SELECT COUNT(*) FROM image_findings)`).Scan(&n); err != nil || n != 0 {
		t.Errorf("leftover rows: %d %v", n, err)
	}
}

func TestImageScanSurvivesSnapshotReplace(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	ctx := context.Background()
	snap := HostSnapshot{Name: "a", ZabbixID: "1", PackagesAt: e.s.now(), ContainersKnown: true, Lang: &inventory.LangScan{GeneratedAt: e.s.now()}, Containers: []inventory.Container{ctr("c", digA, "r/c", "")}}
	_ = e.s.ReplaceSnapshot(ctx, []HostSnapshot{snap})
	if err := e.s.SaveImageScan(ctx, digA, "r/c@"+digA, "db1", 0, nil); err != nil {
		t.Fatal(err)
	}
	// The next inventory refresh rewrites containers; the scan result stays.
	_ = e.s.ReplaceSnapshot(ctx, []HostSnapshot{snap})
	d, _, _ := e.s.GetHost(ctx, "a")
	if v := d.ContainerViews[0]; v.Scan != ImageScanned || v.Total != 0 {
		t.Errorf("clean image after refresh: %+v", v)
	}
}

func TestProxiedContainerView(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	ctx := context.Background()
	c := inventory.Container{Name: "dovecot", ImageRef: "ghcr.io/mailcow/dovecot:2", ImageDigest: digA, State: "running",
		ScanRef: "harbor.example/ghcr-proxy/mailcow/dovecot@" + digA}
	snap := HostSnapshot{Name: "a", ZabbixID: "1", PackagesAt: e.s.now(), ContainersKnown: true, Lang: &inventory.LangScan{GeneratedAt: e.s.now()},
		Origin: &inventory.Origins{Known: true}, Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{},
		Containers: []inventory.Container{c}}
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{snap}); err != nil {
		t.Fatal(err)
	}
	view := func() ContainerView {
		vs, err := e.s.containerViews(ctx, "a")
		if err != nil || len(vs) != 1 {
			t.Fatalf("%v %v", vs, err)
		}
		return vs[0]
	}
	v := view()
	if v.ImageRef != c.ImageRef || v.Proxy != "harbor.example/ghcr-proxy" || v.Scan != ImagePending {
		t.Errorf("pending: %+v", v)
	}
	// A failed proxy scan is not covered (failed, with the error), never clean.
	if err := e.s.SaveImageScanFailure(ctx, digA, c.ScanRef, "pull through proxy failed"); err != nil {
		t.Fatal(err)
	}
	if v = view(); v.Scan != ImageFailed || !strings.Contains(v.Reason, "proxy failed") || v.Total != 0 {
		t.Errorf("failed: %+v", v)
	}
}

// The hint of ImageMissing must fit every cause (an image built on the host that was never in the
// registry, an image that left it): it says what the data shows and guesses no cause.
func TestNotInRegistryHintGuessesNoCause(t *testing.T) {
	t.Parallel()
	if !strings.Contains(NotInRegistryHint, "not in the registry") {
		t.Errorf("NotInRegistryHint %q does not say the image is not in the registry", NotInRegistryHint)
	}
	for _, s := range []string{"built locally", "removed from"} {
		if strings.Contains(NotInRegistryHint, s) {
			t.Errorf("NotInRegistryHint %q guesses a cause (%q)", NotInRegistryHint, s)
		}
	}
}
