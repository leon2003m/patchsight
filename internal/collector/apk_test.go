package collector

import (
	"context"
	"slices"
	"testing"

	"patchsight/internal/store"
)

const (
	alpineOS      = `{"os_type":"linux","product_name":"Alpine Linux v3.21"}`
	alpineApk     = "#pw-v1 apk\nbusybox\t1.37.0-r12\tx86_64\tbusybox\nlibcrypto3\t3.3.2-r1\tx86_64\topenssl\nmusl\t1.2.5-r9\tx86_64\tmusl\n"
	alpineUpgrade = "#pw-v1 apk-upgradable\nlibcrypto3\t3.3.2-r1\t3.3.2-r2\n"
)

// newAlpineEnv is a host that reports like an Alpine Linux host. The dpkg family items hold garbage on
// purpose: their agent scripts cannot run on Alpine, and an Alpine host must not read them.
func newAlpineEnv(t *testing.T) *staleEnv {
	e := newStaleEnv(t)
	e.src.values["1-"+KeyOS] = alpineOS
	e.src.values["1-"+KeyApk] = alpineApk
	e.src.values["1-"+KeyApkUpgradable] = alpineUpgrade
	e.src.values["1-"+KeyDpkg] = "error text of a failed dpkg script"
	e.src.values["1-"+KeyUpgradable] = "error text of a failed apt script"
	e.src.values["1-"+KeyOrigin] = "error text of a failed origin script"
	return e
}

func TestAlpineHostUsesApkItems(t *testing.T) {
	e := newAlpineEnv(t)
	h, s := e.run()
	if h.OS.ID != "alpine" || h.OS.Version != "3.21" || !h.OS.Supported() {
		t.Fatalf("os=%+v", h.OS)
	}
	if h.Packages != 3 || h.Upgradable != 1 {
		t.Errorf("packages=%d upgradable=%d", h.Packages, h.Upgradable)
	}
	if len(s.StaleItems) != 0 || s.OSUnsupported || s.CoverageState != store.StateOK {
		t.Errorf("a healthy Alpine host is covered: %+v", s)
	}
	pkgs, err := e.st.HostPackages(context.Background(), "web1")
	if err != nil || len(pkgs) != 3 {
		t.Fatalf("%+v %v", pkgs, err)
	}
	// the advisories name the origin: libcrypto3 is matched as openssl
	if p := pkgs[1]; p.Name != "libcrypto3" || p.SourceName != "openssl" || p.Version != "3.3.2-r1" {
		t.Errorf("%+v", p)
	}
}

func TestAlpineHostBrokenApkItemIsNotCovered(t *testing.T) {
	for name, val := range map[string]string{
		"no header":   "bash: pw-apk.sh: not found",
		"bad row":     alpineApk + "evil;name\t1-r0\tx86_64\tx\n",
		"header only": "#pw-v1 apk\n",
		"absent":      "#pw-v1 apk\n@absent\n",
		"wrong kind":  "#pw-v1 pacman\nbash\t5\tx86_64\trepo\n",
	} {
		t.Run(name, func(t *testing.T) {
			e := newAlpineEnv(t)
			e.src.values["1-"+KeyApk] = val
			_, s := e.run()
			if !slices.Contains(s.TruncatedItems, KeyDpkg) || s.CoverageState != store.StateUnknown {
				t.Fatalf("must be incomplete: %+v", s)
			}
		})
	}
	e := newAlpineEnv(t)
	delete(e.src.values, "1-"+KeyApk)
	if _, s := e.run(); !slices.Contains(s.StaleItems, KeyDpkg) || s.CoverageState != store.StateUnknown {
		t.Fatalf("no package list must be unknown, not clean: %+v", s)
	}
}

// An index that is too old makes pw-apk-upgradable.sh fail: Zabbix marks the item unsupported. That is
// unknown, never "nothing to upgrade".
func TestAlpineHostUpgradableUnsupportedIsUnknown(t *testing.T) {
	e := newAlpineEnv(t)
	e.src.unsupported = map[string]bool{"1-" + KeyApkUpgradable: true}
	h, s := e.run()
	if !slices.Contains(s.StaleItems, KeyUpgradable) || s.CoverageState != store.StateUnknown || h.Upgradable != 0 {
		t.Fatalf("%+v %+v", h, s)
	}
}

// A host that is not Alpine never reads the apk items.
func TestDebianHostIgnoresApkItems(t *testing.T) {
	e := newStaleEnv(t)
	e.src.values["1-"+KeyOS] = debianOS
	e.src.values["1-"+KeyApk] = alpineApk
	e.src.values["1-"+KeyApkUpgradable] = alpineUpgrade
	h, s := e.run()
	if h.Packages != 1 || h.Upgradable != 1 || s.CoverageState != store.StateOK {
		t.Fatalf("%+v %+v", h, s)
	}
}

// Every OS PatchSight has no package or advisory data for is "not covered: OS not supported" in the host
// summary, whatever the other items say, and never clean (also when every item is fresh and full).
func TestUnsupportedOSIsNotCoveredNeverClean(t *testing.T) {
	for _, pretty := range []string{
		"openSUSE Tumbleweed", "Amazon Linux 2023.6.20241010", "Gentoo Linux", "Manjaro Linux",
		"Alpine Linux edge", "FreeBSD 14.1-RELEASE", "Void Linux",
	} {
		for _, kind := range []string{"linux", "freebsd"} {
			t.Run(kind+"/"+pretty, func(t *testing.T) {
				e := newStaleEnv(t)
				e.src.values["1-"+KeyOS] = `{"os_type":"` + kind + `","product_name":"` + pretty + `"}`
				h, s := e.run()
				if h.OS.ID != "" || h.OS.Pretty != pretty || !h.UnsupportedOS() || h.DataState() != "unsupported OS" {
					t.Fatalf("host list: %+v state=%q", h.OS, h.DataState())
				}
				if !s.OSUnsupported || s.CoverageState != store.StateOSUnsupported || s.OSPretty != pretty {
					t.Fatalf("coverage: %+v", s)
				}
			})
		}
	}
}
