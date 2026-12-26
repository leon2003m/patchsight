package vuln

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// TestIntegrationLang runs the real scanner end to end with the real trivy on
// the items a lab host delivers (<dir>/lang.item, host.dpkg, host.os): the
// Python/npm packages must be CVE-matched, carry ecosystem and path, and must
// not produce a fix proposal. Skipped unless PW_ITEST_LANG_DIR is set
// (lab/scripts/verify.sh prepares it).
func TestIntegrationLang(t *testing.T) {
	dir := os.Getenv("PW_ITEST_LANG_DIR")
	if dir == "" {
		t.Skip("PW_ITEST_LANG_DIR not set (see lab/scripts/verify.sh)")
	}
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		must(t, err)
		return string(b)
	}
	dpkg, err := inventory.ParseDpkg(read("host.dpkg"))
	must(t, err)
	osInfo, err := inventory.ParseOS(read("host.os"))
	must(t, err)
	lang, err := inventory.ParseLang(read("lang.item"))
	must(t, err)

	tr := &Trivy{Binary: filepath.Join(dir, "trivy"), CacheDir: filepath.Join(dir, "cache"), Timeout: 3 * time.Minute}
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	must(t, err)
	defer st.Close()
	ctx := context.Background()
	must(t, st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "lab", ZabbixID: "1", OS: osInfo, Packages: dpkg.Items, Lang: &lang}}))
	sc := &Scanner{Engine: tr, Store: st, Interval: time.Hour, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	sc.Once(ctx)

	fs, _, err := st.ListFindings(ctx, "lab", "", 100000)
	must(t, err)
	found := map[string]int{}
	for _, f := range fs {
		if f.Ecosystem == store.EcoDeb {
			continue
		}
		if f.Path == "" {
			t.Errorf("language finding without path: %+v", f)
		}
		found[f.Ecosystem+"/"+f.Pkg+"@"+f.Installed]++
	}
	for _, want := range []string{"pypi/requests@2.25.1", "npm/lodash@4.17.20"} {
		if found[want] == 0 {
			t.Errorf("no CVE finding for %s", want)
		}
		t.Logf("LANG FINDINGS %s: %d", want, found[want])
	}
	ps, err := st.ListProposals(ctx, 100)
	must(t, err)
	t.Logf("proposals: %d", len(ps))
	for _, p := range ps {
		for _, tg := range p.Targets {
			if tg.Pkg == "requests" || tg.Pkg == "lodash" {
				t.Errorf("language package in a proposal: %+v", tg)
			}
		}
	}
}
