package collector

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

const (
	rockyOS    = `{"os_type":"linux","product_name":"Rocky Linux 9.3 (Blue Onyx)"}`
	debianOS   = `{"os_type":"linux","product_name":"Debian GNU/Linux 12 (bookworm)"}`
	rpmPkgList = "#pw-v1 rpm\nopenssl-libs\t1\t3.0.7\t24.el9\tx86_64\topenssl-3.0.7-24.el9.src.rpm\nbash\t\t5.1.8\t6.el9\tx86_64\tbash-5.1.8-6.el9.src.rpm\n"
	rpmUpdates = "#pw-v1 rpm-updates\nbash\t5.1.8-6.el9\t5.1.8-9.el9\tbaseos\n"
	rpmOrigin  = "#pw-v1 rpm-origin\n@distro\tknown\ndocker-ce\t26.1-1.el9\tDocker-Inc\t\t\n"
)

// rpmEnv is the stale test environment with a Rocky Linux host: the rpm items are the real ones, the dpkg items
// say "@absent" (what the agent scripts print on a host without dpkg).
func rpmEnv(t *testing.T) *staleEnv {
	e := newStaleEnv(t)
	e.src.values = map[string]string{
		"1-" + KeyOS:             rockyOS,
		"1-" + KeyRpm:            rpmPkgList,
		"1-" + KeyRpmUpdates:     rpmUpdates,
		"1-" + KeyRpmOrigin:      rpmOrigin,
		"1-" + KeyDpkg:           "#pw-v1 dpkg\n@absent\n",
		"1-" + KeyUpgradable:     "#pw-v1 apt-upgradable\n@absent\n",
		"1-" + KeyOrigin:         "#pw-v1 dpkg-origin\n@absent\n",
		"1-" + KeyUnmanagedFiles: "#pw-v1 unmanaged-files\n",
		"1-" + KeyUnmanagedProcs: "#pw-v1 unmanaged-procs\n",
		"1-" + KeyDocker:         "#pw-v1 docker\n",
		"1-" + KeyReboot:         "0",
		"1-" + KeyLang:           "#pw-v1 lang\n@generated\t" + e.now.Format(time.RFC3339) + "\n@truncated\t0",
	}
	return e
}

func TestRpmHostHealthy(t *testing.T) {
	e := rpmEnv(t)
	h, s := e.run()
	if h.Packages != 2 || h.Upgradable != 1 || len(h.StaleItems) != 0 || s.CoverageState != store.StateOK {
		t.Fatalf("%+v\n%+v\n%s", h, s, e.logs)
	}
	if h.OS.ID != "rocky" || h.OS.Version != "9" {
		t.Errorf("os %+v", h.OS)
	}
	if s.OutOfDistro != 1 { // docker-ce is not a package of the distribution vendor
		t.Errorf("out of distro: %d", s.OutOfDistro)
	}
	pkgs, err := e.st.HostPackages(context.Background(), "web1")
	if err != nil || len(pkgs) != 2 {
		t.Fatalf("%v %+v", err, pkgs)
	}
	i := slices.IndexFunc(pkgs, func(p inventory.Package) bool { return p.Name == "openssl-libs" })
	if i < 0 || pkgs[i].Version != "1:3.0.7-24.el9" || pkgs[i].SourceName != "openssl" {
		t.Errorf("%+v", pkgs)
	}
	if s.Upgradable == nil || *s.Upgradable != 1 {
		t.Errorf("upgradable %v", s.Upgradable)
	}
}

func TestRpmHostIgnoresDebItems(t *testing.T) {
	// The dpkg items of an RPM host are not read at all: an unsupported one (old agent with a
	// failing script) must not turn the host stale.
	e := rpmEnv(t)
	e.src.unsupported = map[string]bool{"1-" + KeyDpkg: true, "1-" + KeyUpgradable: true, "1-" + KeyOrigin: true}
	h, s := e.run()
	if len(h.StaleItems) != 0 || s.CoverageState != store.StateOK || h.Packages != 2 {
		t.Fatalf("%+v %+v\n%s", h, s, e.logs)
	}
}

func TestDebHostIgnoresRpmItems(t *testing.T) {
	// A Debian host while the template already has the rpm items but the agent does not: they are
	// unsupported or empty, and the host stays as healthy as before.
	e := newStaleEnv(t)
	e.src.values["1-"+KeyOS] = debianOS
	e.src.values["1-"+KeyRpm] = "#pw-v1 rpm\n@absent\n"
	e.src.unsupported = map[string]bool{"1-" + KeyRpm: true, "1-" + KeyRpmUpdates: true, "1-" + KeyRpmOrigin: true}
	h, s := e.run()
	if len(h.StaleItems) != 0 || s.CoverageState != store.StateOK || h.Packages != 1 || h.Upgradable != 1 {
		t.Fatalf("%+v %+v\n%s", h, s, e.logs)
	}
}

func TestRpmHostStaleAndMissing(t *testing.T) {
	// The updates item is too old: the same state as a stale apt item.
	e := rpmEnv(t)
	e.src.clocks = map[string]time.Time{"1-" + KeyRpmUpdates: e.now.Add(-MaxItemAge - time.Hour)}
	h, s := e.run()
	if !slices.Equal(h.StaleItems, []string{KeyUpgradable}) || s.CoverageState != store.StateUnknown || h.Upgradable != 0 {
		t.Fatalf("stale updates: %+v %+v", h, s)
	}
	if !strings.Contains(e.logs.String(), "key="+KeyUpgradable) {
		t.Errorf("no warning:\n%s", e.logs)
	}

	// The package item has no value at all.
	e = rpmEnv(t)
	delete(e.src.values, "1-"+KeyRpm)
	h, s = e.run()
	if !slices.Contains(h.StaleItems, KeyDpkg) || s.CoverageState != store.StateUnknown {
		t.Fatalf("missing packages: %+v %+v", h, s)
	}

	// Unsupported rpm item (the script failed): old value not trusted.
	e = rpmEnv(t)
	e.src.unsupported = map[string]bool{"1-" + KeyRpm: true}
	h, s = e.run()
	if !slices.Contains(h.StaleItems, KeyDpkg) || s.CoverageState != store.StateUnknown {
		t.Fatalf("unsupported packages: %+v %+v", h, s)
	}
}

func TestRpmHostBadValuesAreNotClean(t *testing.T) {
	for name, tc := range map[string]struct {
		key, val string
		item     string // the dpkg-named key that shows the problem
	}{
		"empty package list":   {KeyRpm, "#pw-v1 rpm\n", KeyDpkg},
		"absent packages":      {KeyRpm, "#pw-v1 rpm\n@absent\n", KeyDpkg},
		"rejected row":         {KeyRpm, rpmPkgList + "bad name\t\t1\t1\tx86_64\t\n", KeyDpkg},
		"no header":            {KeyRpm, "rpm: command not found", KeyDpkg},
		"absent updates":       {KeyRpmUpdates, "#pw-v1 rpm-updates\n@absent\n", KeyUpgradable},
		"updates wrong header": {KeyRpmUpdates, "#pw-v1 apt-upgradable\n", KeyUpgradable},
	} {
		t.Run(name, func(t *testing.T) {
			e := rpmEnv(t)
			e.src.values["1-"+tc.key] = tc.val
			h, s := e.run()
			if s.CoverageState != store.StateUnknown {
				t.Fatalf("coverage %s: %+v\n%s", s.CoverageState, h, e.logs)
			}
			if !slices.Contains(s.TruncatedItems, tc.item) {
				t.Errorf("truncated %v lacks %s", s.TruncatedItems, tc.item)
			}
		})
	}
	// An absent origin never means "all packages are from the distribution".
	e := rpmEnv(t)
	e.src.values["1-"+KeyRpmOrigin] = "#pw-v1 rpm-origin\n@absent\n"
	_, s := e.run()
	if s.CoverageState != store.StateUnknown {
		t.Errorf("absent origin: coverage %s", s.CoverageState)
	}
}

func TestRpmFirstOSMissing(t *testing.T) {
	// Without a readable OS the family is unknown: the dpkg items count (as before) and say "@absent", so the
	// host is not covered. It is never shown as clean.
	e := rpmEnv(t)
	delete(e.src.values, "1-"+KeyOS)
	h, s := e.run()
	if s.CoverageState != store.StateUnknown || h.Packages != 0 {
		t.Fatalf("%+v %+v", h, s)
	}
}
