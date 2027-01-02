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

// A container whose image has no registry digest (built locally or never pulled) is not scanned and
// counts as not covered, never as clean. Its reason states only what PatchSight knows (no registry
// digest) and names no removed item.
func TestLocallyBuiltImageNotCovered(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	imgID := "sha256:" + strings.Repeat("1", 64)
	reg := "sha256:" + strings.Repeat("f", 64)
	docker := "#pw-v1 docker\n" +
		"local\tmyapp:1\t\t\trunning\t\t\t" + imgID + "\n" +
		"registry\tregistry:5000/demo:1\t" + reg + "\t\trunning\t\t\t" + imgID + "\n"
	src := &fakeSrc{
		hosts:  []zabbix.Host{{ID: "1", Name: "web1"}},
		values: map[string]string{"1-" + KeyDocker: docker},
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
	v := by["local"]
	if v.Scan != store.ImageSkipped || v.ScanRef != "" || v.Reason != images.ReasonNoDigest || images.IsLocalScanRef(v.ScanRef) {
		t.Errorf("local: %+v", v)
	}
	for _, bad := range []string{"image.pkgs", "package list", "item"} {
		if strings.Contains(v.Reason, bad) {
			t.Errorf("reason %q names %q", v.Reason, bad)
		}
	}
	if v := by["registry"]; v.ScanRef != "registry:5000/demo@"+reg || v.Scan != store.ImagePending {
		t.Errorf("registry: %+v", v)
	}
	hs, _ := st.ListHosts(ctx)
	if len(hs) != 1 || hs[0].ContainersNotScanned != 2 || hs[0].NotCovered() != 2 {
		t.Errorf("host list: %+v", hs)
	}
}
