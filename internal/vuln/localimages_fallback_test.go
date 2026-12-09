package vuln

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

func TestLocalImageFallbackKeepsRegistryError(t *testing.T) {
	ctx := context.Background()
	if store.NotFoundErrorPrefix != NotFoundPrefix {
		t.Fatalf("store.NotFoundErrorPrefix %q differs from NotFoundPrefix %q", store.NotFoundErrorPrefix, NotFoundPrefix)
	}
	l := localImage(t, "Debian GNU/Linux 12 (bookworm)", "deb", "bash\t5.2-1\tamd64\tbash\t5.2-1")
	c1 := localContainer("gone", l)
	nf := digest('b')
	c1.RegistryDigest, c1.RegistryRef = nf, "registry:5000/gone@"+nf
	sc, _, st, _ := localSetup(t, c1)
	if err := st.SaveImageScanFailure(ctx, nf, "r", NotFoundPrefix+": manifest unknown"); err != nil {
		t.Fatal(err)
	}
	sc.Once(ctx)
	d, _, _ := st.GetHost(ctx, "h")
	v := d.ContainerViews[0]
	if v.Scan != store.ImageLimited || !slices.Contains(v.Limits, store.LimitLocalOSOnly) || v.Total != 1 {
		t.Errorf("%+v", v)
	}
	if slices.ContainsFunc(v.Limits, func(x string) bool { return strings.HasPrefix(x, store.LimitRegistryFailedPrefix) }) {
		t.Errorf("not found at the registry is the normal case of a local build, no failure limit: %v", v.Limits)
	}

	// a login failure stays visible, with the package list findings in addition (never clean)
	af := digest('d')
	if err := st.SaveImageScanFailure(ctx, af, "r", "unauthorized: authentication, required\nfor registry:5000"); err != nil {
		t.Fatal(err)
	}
	l2 := localImage(t, "Debian GNU/Linux 12 (bookworm)", "deb", "bash\t5.2-1\tamd64\tbash\t5.2-1", "curl\t8.0-1\tamd64\tcurl\t8.0-1")
	c2 := localContainer("auth", l2)
	c2.RegistryDigest, c2.RegistryRef = af, "registry:5000/auth@"+af
	snap := store.HostSnapshot{Name: "h", ZabbixID: "1", ContainersKnown: true, Containers: []inventory.Container{c2}}
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{snap}); err != nil {
		t.Fatal(err)
	}
	sc.Once(ctx)
	d, _, _ = st.GetHost(ctx, "h")
	v = d.ContainerViews[0]
	if v.Scan != store.ImageLimited || v.Total != 1 || !strings.Contains(v.Reason, "scan from the registry failed (unauthorized: authentication required for registry:5000)") {
		t.Fatalf("%+v", v)
	}

	// the registry scanner still takes the registry digest of a fallback container
	reg := &fakeImages{db: DBStatus{Present: true, UpdatedAt: time.Date(2026, 12, 8, 11, 0, 0, 0, time.UTC)}}
	(&ImageScanner{Engine: reg, Store: st, Log: sc.Log, now: func() time.Time { return sc.clock().Add(retryAfter + time.Minute) }}).Once(ctx)
	if len(reg.calls) != 1 || reg.calls[0] != "registry:5000/auth@"+af {
		t.Fatalf("registry scan calls: %v", reg.calls)
	}
}
