package collector

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"patchsight/internal/images"
	"patchsight/internal/inventory"
	"patchsight/internal/store"
	"patchsight/internal/zabbix"
)

// A container without registry digest is linked by image ID to its block of the
// patchsight.docker.image.pkgs item. Whatever cannot be linked stays "not scanned" with a reason.
func TestLocalImagesLinked(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	id := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	reg := "sha256:" + strings.Repeat("f", 64)
	ctr := func(name, ref, digest, imgid string) string {
		return name + "\t" + ref + "\t" + digest + "\t\trunning\t\t\t" + imgid + "\n"
	}
	docker := "#pw-v1 docker\n" +
		ctr("deb", "myapp:1", "", id("1")) +
		ctr("deb2", "myapp:1", "", id("1")) +
		ctr("alpine", "alp:1", "", id("2")) +
		ctr("rpm", "rocky:1", "", id("3")) +
		ctr("noblock", "other:1", "", id("4")) +
		ctr("oldagent", "old:1", "", "") +
		ctr("registry", "registry:5000/demo:1", reg, id("5"))
	pkgs := "#pw-v1 docker-image-pkgs\n" +
		"@image\t" + id("1") + "\tok\tdeb\tDebian GNU/Linux 12 (bookworm)\n" +
		"bash\t5.2-1\tamd64\tbash\t5.2-1\n" +
		"@image\t" + id("2") + "\tunsupported-db\t-\tAlpine Linux v3.20\n" +
		"@image\t" + id("3") + "\trpm-no-tool\trpm\tRocky Linux 9.3 (Blue Onyx)\n" +
		"@end\n"
	src := &fakeSrc{
		hosts: []zabbix.Host{{ID: "1", Name: "web1"}, {ID: "2", Name: "web2"}},
		values: map[string]string{
			"1-" + KeyDocker:          docker,
			"1-" + KeyDockerImagePkgs: pkgs,
			"2-" + KeyDocker:          docker, // the same list, but no image package item: unknown
		},
	}
	pol, _ := images.NewPolicy([]string{"registry:5000"})
	c := &Collector{Src: src, Store: st, Images: pol, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx := context.Background()
	if err := c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	h, _, _ := st.GetHost(ctx, "web1")
	by := map[string]store.ContainerView{}
	for _, v := range h.ContainerViews {
		by[v.Name] = v
	}
	for _, n := range []string{"deb", "deb2"} {
		v := by[n]
		if v.Scan != store.ImagePending || !images.IsLocalScanRef(v.ScanRef) || !strings.HasPrefix(v.ScanRef, "local-image/myapp@sha256:") || v.ImageDigest == "" {
			t.Errorf("%s: %+v", n, v)
		}
	}
	if by["deb"].ImageDigest != by["deb2"].ImageDigest || by["deb"].ImageDigest == id("1") {
		t.Errorf("content key: %q %q", by["deb"].ImageDigest, by["deb2"].ImageDigest)
	}
	for n, want := range map[string]string{"alpine": "not supported", "rpm": "no rpm tool", "noblock": "no package list was delivered"} {
		if v := by[n]; v.Scan != store.ImageSkipped || v.ScanRef != "" || !strings.Contains(v.Reason, want) {
			t.Errorf("%s: %+v", n, v)
		}
	}
	if v := by["oldagent"]; v.Scan != store.ImageSkipped || v.Reason != images.ReasonOff && !strings.Contains(v.Reason, "no registry digest") {
		t.Errorf("oldagent: %+v", v)
	}
	if v := by["registry"]; v.ScanRef != "registry:5000/demo@"+reg {
		t.Errorf("registry image: %+v", v)
	}
	q, err := st.LocalImageQueue(ctx)
	if err != nil || len(q) != 1 || q[0].Digest != by["deb"].ImageDigest || q[0].Known {
		t.Fatalf("queue: %v %+v", err, q)
	}
	l, err := st.LocalImagePackages(ctx, q[0].Digest)
	if err != nil || len(l.Packages) != 1 || l.OS.ID != "debian" || l.OS.Version != "12" || l.Format != "deb" {
		t.Fatalf("stored list: %v %+v", err, l)
	}
	// the registry scanner must not see the locally built image
	if tg, _ := st.ImageTargets(ctx); len(tg) != 1 || strings.HasPrefix(tg[0].Ref, "local-image/") {
		t.Errorf("image targets: %+v", tg)
	}

	// the host without the item: every container without digest is not scanned
	h2, _, _ := st.GetHost(ctx, "web2")
	for _, v := range h2.ContainerViews {
		if images.IsLocalScanRef(v.ScanRef) {
			t.Errorf("web2 %s was linked without an item: %+v", v.Name, v)
		}
	}

	// a malformed item (no @end line) and an unsupported one are the same: not scanned, host coverage untouched
	src.values["1-"+KeyDockerImagePkgs] = strings.TrimSuffix(pkgs, "@end\n")
	if err := c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	h, _, _ = st.GetHost(ctx, "web1")
	for _, v := range h.ContainerViews {
		if images.IsLocalScanRef(v.ScanRef) {
			t.Errorf("%s linked from a cut list", v.Name)
		}
	}
	if h.DockerState != store.StateOK {
		t.Errorf("docker state %v", h.DockerState)
	}
	var _ = inventory.ImgOK
}
