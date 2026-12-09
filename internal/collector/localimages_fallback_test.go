package collector

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"patchsight/internal/images"
	"patchsight/internal/store"
	"patchsight/internal/zabbix"
)

// A container with a registry digest goes to the registry scan first. The package list of the host is used
// when the registry is not allowed or does not have the image, and in addition when the registry scan failed.
// A successful registry scan always wins.
func TestRegistryDigestFallsBackToPackageList(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	id := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	dg := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	ctr := func(name, ref, digest, imgid string) string {
		return name + "\t" + ref + "\t" + digest + "\t\trunning\t\t\t" + imgid + "\n"
	}
	docker := "#pw-v1 docker\n" +
		ctr("pending", "registry:5000/a:1", dg("a"), id("1")) +
		ctr("notfound", "registry:5000/b:1", dg("b"), id("2")) +
		ctr("ok", "registry:5000/c:1", dg("c"), id("3")) +
		ctr("authfail", "registry:5000/d:1", dg("d"), id("4")) +
		ctr("foreign", "other.example/e:1", dg("e"), id("5")) +
		ctr("noblock", "registry:5000/f:1", dg("f"), id("6")) // no block for this image: the registry result stays
	block := func(c string) string {
		return "@image\t" + id(c) + "\tok\tdeb\tDebian GNU/Linux 12 (bookworm)\nbash\t5.2-1\tamd64\tbash\t5.2-1\n"
	}
	pkgs := "#pw-v1 docker-image-pkgs\n" + block("1") + block("2") + block("3") + block("4") + block("5") + "@end\n"
	src := &fakeSrc{
		hosts:  []zabbix.Host{{ID: "1", Name: "web1"}},
		values: map[string]string{"1-" + KeyDocker: docker, "1-" + KeyDockerImagePkgs: pkgs},
	}
	pol, _ := images.NewPolicy([]string{"registry:5000"})
	c := &Collector{Src: src, Store: st, Images: pol, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx := context.Background()
	if err := c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	by := func() map[string]store.ContainerView {
		h, _, _ := st.GetHost(ctx, "web1")
		m := map[string]store.ContainerView{}
		for _, v := range h.ContainerViews {
			m[v.Name] = v
		}
		return m
	}
	v := by()
	// first poll: no registry result yet. Only the allowlist decides.
	for n, local := range map[string]bool{"pending": false, "notfound": false, "ok": false, "authfail": false, "foreign": true, "noblock": false} {
		if images.IsLocalScanRef(v[n].ScanRef) != local {
			t.Errorf("first poll %s: local=%v, %+v", n, !local, v[n])
		}
	}
	if v["foreign"].ImageDigest == dg("e") {
		t.Errorf("foreign: %+v", v["foreign"])
	}

	// registry results: not found, success, login failure
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.SaveImageScanFailure(ctx, dg("b"), "registry:5000/b@"+dg("b"), "digest not found at the registry (not scanned): manifest unknown"))
	must(st.SaveImageScan(ctx, dg("c"), "registry:5000/c@"+dg("c"), "db1", 0, nil))
	must(st.SaveImageScanFailure(ctx, dg("d"), "registry:5000/d@"+dg("d"), "unauthorized: authentication required"))
	must(st.SaveImageScanFailure(ctx, dg("f"), "registry:5000/f@"+dg("f"), "digest not found at the registry (not scanned)"))
	must(c.Once(ctx))
	v = by()
	if v["pending"].ScanRef != "registry:5000/a@"+dg("a") {
		t.Errorf("pending stays on the registry: %+v", v["pending"])
	}
	if v["ok"].ScanRef != "registry:5000/c@"+dg("c") {
		t.Errorf("a successful registry scan wins: %+v", v["ok"])
	}
	for _, n := range []string{"notfound", "authfail"} {
		x := v[n]
		if !images.IsLocalScanRef(x.ScanRef) {
			t.Errorf("%s: %+v", n, x)
		}
	}
	if v["noblock"].ScanRef != "registry:5000/f@"+dg("f") {
		t.Errorf("no package list, no fallback: %+v", v["noblock"])
	}
	// the registry scan of a fallback container keeps being a target (the registry result wins when it works)
	tg, _ := st.ImageTargets(ctx)
	got := map[string]bool{}
	for _, x := range tg {
		got[x.Digest] = true
	}
	if !got[dg("b")] || !got[dg("d")] || !got[dg("a")] {
		t.Errorf("registry scan targets: %v", got)
	}
	// and the registry result is not pruned
	must(st.PruneImages(ctx))
	if s, _ := st.RegistryScanStates(ctx, []string{dg("b"), dg("d")}); len(s) != 2 {
		t.Errorf("registry scan state pruned: %v", s)
	}

	// the registry works again: it wins at the next poll
	must(st.SaveImageScan(ctx, dg("b"), "registry:5000/b@"+dg("b"), "db1", 0, nil))
	must(c.Once(ctx))
	if x := by()["notfound"]; x.ScanRef != "registry:5000/b@"+dg("b") {
		t.Errorf("registry scan works again: %+v", x)
	}

	// registry scanning off: the list is used
	c.Images = nil
	must(c.Once(ctx))
	if x := by()["pending"]; !images.IsLocalScanRef(x.ScanRef) {
		t.Errorf("pending, scanning off: %+v", x)
	}
}
