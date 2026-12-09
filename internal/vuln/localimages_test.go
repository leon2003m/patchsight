package vuln

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"patchsight/internal/images"
	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

func localImage(t *testing.T, pretty, format string, rows ...string) *inventory.LocalImage {
	t.Helper()
	id := "sha256:" + strings.Repeat("1", 64)
	r, err := inventory.ParseDockerImagePkgs("#pw-v1 docker-image-pkgs\n@image\t" + id + "\tok\t" + format + "\t" + pretty + "\n" + strings.Join(rows, "\n") + "\n@end\n")
	if err != nil || len(r.Images) != 1 || r.Images[0].SkipReason() != "" {
		t.Fatalf("image block: %v %+v", err, r)
	}
	return &r.Images[0]
}

func localContainer(name string, l *inventory.LocalImage) inventory.Container {
	d := l.Digest()
	return inventory.Container{Name: name, ImageRef: "myapp:1", ImageID: l.ImageID, ImageDigest: d, State: "running",
		ScanRef: images.LocalScanRef("myapp:1", d), LocalImage: l}
}

func localSetup(t *testing.T, cs ...inventory.Container) (*LocalImageScanner, *fakeEngine, *store.Store, *time.Time) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	clock := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	st.SetClock(func() time.Time { return clock })
	snap := store.HostSnapshot{Name: "h", ZabbixID: "1", ContainersKnown: true, Containers: cs}
	if err := st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{snap}); err != nil {
		t.Fatal(err)
	}
	eng := &fakeEngine{db: DBStatus{Present: true, UpdatedAt: clock.Add(-time.Hour)},
		out: []store.Finding{{Pkg: "bash", Installed: "5.2-1", VulnID: "CVE-2026-1", Severity: "HIGH", Status: "affected", Ecosystem: store.EcoDeb}}}
	sc := &LocalImageScanner{Engine: eng, Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), now: func() time.Time { return clock }}
	return sc, eng, st, &clock
}

func TestLocalImageScanOSPackagesOnly(t *testing.T) {
	ctx := context.Background()
	l := localImage(t, "Debian GNU/Linux 12 (bookworm)", "deb", "bash\t5.2-1\tamd64\tbash\t5.2-1")
	sc, eng, st, clock := localSetup(t, localContainer("web", l), localContainer("twin", l),
		inventory.Container{Name: "plain", ImageRef: "x:1", State: "running", SkipReason: "no registry digest"})

	// the registry image scanner leaves the container alone (no scan reference it could hand to Trivy)
	reg := &fakeImages{db: eng.db}
	(&ImageScanner{Engine: reg, Store: st, Log: sc.Log, now: sc.now}).Once(ctx)
	if len(reg.calls) != 0 {
		t.Fatalf("registry scanner took a locally built image: %v", reg.calls)
	}

	sc.Once(ctx)
	if eng.n != 1 { // two containers, one image: one scan
		t.Fatalf("trivy runs: %d", eng.n)
	}
	d, _, _ := st.GetHost(ctx, "h")
	for _, v := range d.ContainerViews {
		switch v.Name {
		case "web", "twin":
			// scanned, but only OS packages: findings shown, never fully covered
			if v.Scan != store.ImageLimited || v.Total != 1 || v.Source != images.LocalSource || !slices.Contains(v.Limits, store.LimitLocalOSOnly) ||
				!strings.Contains(v.Reason, "only the OS packages") {
				t.Errorf("%s: %+v", v.Name, v)
			}
		case "plain":
			if v.Scan != store.ImageSkipped {
				t.Errorf("plain: %+v", v)
			}
		}
	}
	if err := st.SaveScanLimits(ctx, "h", "hash", "db", nil, false, nil); err != nil { // findings stay null until the host OS scan has worked once
		t.Fatal(err)
	}
	hs, _ := st.HostStatus(ctx)
	if hs[0].ContainersNotScanned != 3 || hs[0].Findings == nil || hs[0].Findings.High != 2 {
		t.Errorf("not covered %d, findings %+v", hs[0].ContainersNotScanned, hs[0].Findings)
	}

	// unchanged image and DB: no new scan; a new DB version scans again
	*clock = clock.Add(10 * time.Minute)
	sc.Once(ctx)
	if eng.n != 1 {
		t.Fatalf("rescanned an unchanged image: %d", eng.n)
	}
	eng.db.UpdatedAt = clock.Add(-time.Minute)
	sc.Once(ctx)
	if eng.n != 2 {
		t.Fatalf("no rescan after a DB update: %d", eng.n)
	}
}

func TestLocalImageScanFailureIsNotClean(t *testing.T) {
	ctx := context.Background()
	l := localImage(t, "Debian GNU/Linux 12 (bookworm)", "deb", "bash\t5.2-1\tamd64\tbash\t5.2-1")
	sc, eng, st, clock := localSetup(t, localContainer("web", l))
	eng.fail = true
	sc.Once(ctx)
	d, _, _ := st.GetHost(ctx, "h")
	if v := d.ContainerViews[0]; v.Scan != store.ImageFailed || v.Total != 0 {
		t.Fatalf("%+v", v)
	}
	// retried after the retry gap, not before
	eng.fail = false
	*clock = clock.Add(time.Minute)
	sc.Once(ctx)
	if eng.n != 1 {
		t.Fatalf("retried too early: %d", eng.n)
	}
	*clock = clock.Add(retryAfter)
	sc.Once(ctx)
	if d, _, _ = st.GetHost(ctx, "h"); d.ContainerViews[0].Scan != store.ImageLimited {
		t.Fatalf("%+v", d.ContainerViews[0])
	}
}

func TestLocalImageArchWithoutTrackerData(t *testing.T) {
	ctx := context.Background()
	l := localImage(t, "Arch Linux", "pacman", "glibc\t2.39-1\tx86_64")
	sc, eng, st, _ := localSetup(t, localContainer("arch", l))
	sc.Once(ctx)
	if eng.n != 0 {
		t.Fatalf("Trivy was used for an Arch Linux image")
	}
	d, _, _ := st.GetHost(ctx, "h")
	if v := d.ContainerViews[0]; v.Scan != store.ImageFailed || !strings.Contains(v.Reason, "Arch Linux Security Tracker") {
		t.Fatalf("%+v", v)
	}
}

func TestLocalImageRejectedRowsAreALimit(t *testing.T) {
	ctx := context.Background()
	l := localImage(t, "Debian GNU/Linux 12 (bookworm)", "deb", "bash\t5.2-1\tamd64\tbash\t5.2-1", "bad name\t1\tamd64\tx\t1")
	sc, _, st, _ := localSetup(t, localContainer("web", l))
	sc.Once(ctx)
	d, _, _ := st.GetHost(ctx, "h")
	v := d.ContainerViews[0]
	if v.Scan != store.ImageLimited || !slices.Contains(v.Limits, store.LimitFindingsRejected) || !slices.Contains(v.Limits, store.LimitLocalOSOnly) {
		t.Fatalf("%+v", v)
	}
}
