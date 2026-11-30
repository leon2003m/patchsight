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

// The docker item is classified against the registry allowlist; hostile
// references never get a scan ref, and a missing item stays unknown.
func TestDockerItemClassified(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	d := "sha256:" + strings.Repeat("a", 64)
	src := &fakeSrc{
		hosts: []zabbix.Host{{ID: "1", Name: "web1"}, {ID: "2", Name: "web2"}},
		values: map[string]string{
			"1-" + KeyDocker: "#pw-v1 docker\n" +
				"ok\tregistry:5000/demo:1.0\t" + d + "\tdemo\trunning\n" +
				"local\tmyapp:dev\t\t\trunning\n" +
				"foreign\tevil.example/demo:1\t" + d + "\t\trunning\n" +
				"traversal\tregistry:5000/../etc/x\t" + d + "\t\trunning\n",
			"2-" + KeyDocker: "#pw-v1 docker\n",
		},
	}
	pol, err := images.NewPolicy([]string{"registry:5000"})
	if err != nil {
		t.Fatal(err)
	}
	c := &Collector{Src: src, Store: st, Images: pol, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx := context.Background()
	if err := c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	h, _, _ := st.GetHost(ctx, "web1")
	want := map[string]string{"ok": store.ImagePending, "local": store.ImageSkipped, "foreign": store.ImageSkipped, "traversal": store.ImageSkipped}
	for _, v := range h.ContainerViews {
		if v.Scan != want[v.Name] {
			t.Errorf("%s: %s (%s)", v.Name, v.Scan, v.Reason)
		}
		if v.Name == "ok" && v.ScanRef != "registry:5000/demo@"+d {
			t.Errorf("scan ref %q", v.ScanRef)
		}
	}
	if h.DockerState != store.StateOK || h.ContainersNotScanned != 4 {
		t.Errorf("web1 coverage: %+v", h.Coverage)
	}
	// Delivered but empty = no containers (nothing to scan): known, not unknown.
	h2, _, _ := st.GetHost(ctx, "web2")
	if h2.DockerState != store.StateOK || h2.ContainersNotScanned != 0 || len(h2.ContainerViews) != 0 {
		t.Errorf("web2: %+v", h2.Coverage)
	}
	// Scanning off (nil policy): everything is skipped, nothing scannable.
	c.Images = nil
	if err := c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	tg, _ := st.ImageTargets(ctx)
	h, _, _ = st.GetHost(ctx, "web1")
	if len(tg) != 0 || h.ContainersNotScanned != 4 {
		t.Errorf("scanning off: %v %+v", tg, h.Coverage)
	}
	// An unsupported docker item (stale history value) is unknown, not current. The containers of the last
	// list stay (marked as last known, see store.carryStaleContainers): "not reported" is not "no containers".
	src.unsupported = map[string]bool{"1-" + KeyDocker: true}
	if err := c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	h, _, _ = st.GetHost(ctx, "web1")
	if h.DockerState != store.StateUnknown || len(h.ContainerViews) != 4 {
		t.Errorf("unsupported docker item shown as current, or its last known containers dropped: %d views %+v", len(h.ContainerViews), h.Coverage)
	}
	if n, _, err := st.StaleContainerHosts(ctx); err != nil || n != 1 {
		t.Errorf("stale container hosts %d %v, want 1", n, err)
	}
}
