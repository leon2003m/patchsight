package collector

import (
	"context"
	"slices"
	"testing"
	"time"

	"patchsight/internal/store"
)

const (
	archOS      = `{"os_type":"linux","product_name":"Arch Linux"}`
	archPacman  = "#pw-v1 pacman\nbash\t5.2.037-2\tx86_64\trepo\nlibxml2\t1:2.14.4-1\tx86_64\trepo\nyay\t12.4.2-1\tx86_64\tforeign\n"
	archUpgrade = "#pw-v1 pacman-upgradable\nlibxml2\t1:2.14.4-1\t1:2.14.5-1\n"
)

// newArchEnv is a host that reports like an Arch Linux host. The dpkg family items hold garbage on purpose:
// their agent scripts cannot run on Arch, and an Arch host must not read them.
func newArchEnv(t *testing.T) *staleEnv {
	e := newStaleEnv(t)
	e.src.values["1-"+KeyOS] = archOS
	e.src.values["1-"+KeyPacman] = archPacman
	e.src.values["1-"+KeyPacmanUpgradable] = archUpgrade
	e.src.values["1-"+KeyDpkg] = "error text of a failed dpkg script"
	e.src.values["1-"+KeyUpgradable] = "error text of a failed apt script"
	e.src.values["1-"+KeyOrigin] = "error text of a failed origin script"
	return e
}

func TestArchHostUsesPacmanItems(t *testing.T) {
	e := newArchEnv(t)
	h, s := e.run()
	if h.OS.ID != "arch" || h.OS.Version != "rolling" {
		t.Fatalf("os=%+v", h.OS)
	}
	if h.Packages != 3 || h.Upgradable != 1 {
		t.Errorf("packages=%d upgradable=%d", h.Packages, h.Upgradable)
	}
	if h.OriginState != store.StateOK || h.OutOfDistro != 1 {
		t.Errorf("foreign packages must be the out-of-distro list: %+v", h.Coverage)
	}
	if len(s.StaleItems) != 0 || s.CoverageState != store.StateOK {
		t.Errorf("a healthy Arch host has no stale item: %+v", s)
	}
	pkgs, err := e.st.HostPackages(context.Background(), "web1")
	if err != nil || len(pkgs) != 3 {
		t.Fatalf("%+v %v", pkgs, err)
	}
	if pkgs[1].Name != "libxml2" || pkgs[1].Version != "1:2.14.4-1" || pkgs[1].Arch != "x86_64" {
		t.Errorf("%+v", pkgs[1])
	}
}

func TestArchHostPacmanItemMissingIsNotCovered(t *testing.T) {
	e := newArchEnv(t)
	delete(e.src.values, "1-"+KeyPacman)
	_, s := e.run()
	if !slices.Contains(s.StaleItems, KeyDpkg) || s.CoverageState != store.StateUnknown {
		t.Fatalf("no package list must be unknown, not clean: %+v", s)
	}
}

func TestArchHostBrokenPacmanItemIsNotCovered(t *testing.T) {
	for name, val := range map[string]string{
		"no header":        "pacman: command not found",
		"bad row":          archPacman + "evil;name\t1-1\tx86_64\trepo\n",
		"header only":      "#pw-v1 pacman\n",
		"wrong item kind":  "#pw-v1 dpkg\nbash\t5\tamd64\tbash\t5\n",
		"wrong upgradable": "#pw-v1 pacman-upgradable\n",
	} {
		t.Run(name, func(t *testing.T) {
			e := newArchEnv(t)
			e.src.values["1-"+KeyPacman] = val
			_, s := e.run()
			if !slices.Contains(s.TruncatedItems, KeyDpkg) || s.CoverageState != store.StateUnknown {
				t.Fatalf("must be incomplete: %+v", s)
			}
		})
	}
}

func TestArchHostWithoutCheckupdatesIsUnknown(t *testing.T) {
	e := newArchEnv(t)
	e.src.unsupported = map[string]bool{"1-" + KeyPacmanUpgradable: true}
	h, s := e.run()
	if !slices.Contains(s.StaleItems, KeyUpgradable) || s.CoverageState != store.StateUnknown || h.Upgradable != 0 {
		t.Fatalf("an unsupported upgradable item is unknown, never 'none': %+v %+v", h, s)
	}
}

func TestArchHostStalePacmanList(t *testing.T) {
	e := newArchEnv(t)
	e.src.clocks["1-"+KeyPacman] = e.now.Add(-MaxItemAge - time.Hour)
	h, s := e.run()
	if h.Packages != 3 || !slices.Contains(s.StaleItems, KeyDpkg) || !slices.Contains(s.StaleItems, KeyOrigin) || s.CoverageState != store.StateUnknown {
		t.Fatalf("a stale list is applied but the host is not fully covered: %+v %+v", h, s)
	}
}

// A host that is not Arch Linux never reads the pacman items, even if it has values for them.
func TestDebianHostIgnoresPacmanItems(t *testing.T) {
	e := newStaleEnv(t)
	e.src.values["1-"+KeyOS] = `{"os_type":"linux","product_name":"Debian GNU/Linux 12 (bookworm)"}`
	e.src.values["1-"+KeyPacman] = archPacman
	e.src.values["1-"+KeyPacmanUpgradable] = archUpgrade
	h, s := e.run()
	if h.Packages != 1 || h.Upgradable != 1 || len(s.StaleItems) != 0 || s.CoverageState != store.StateOK {
		t.Fatalf("%+v %+v", h, s)
	}
	// And a host with no OS item at all is not Arch: the pacman items are not read.
	delete(e.src.values, "1-"+KeyOS)
	h, _ = e.run()
	if h.Packages != 1 {
		t.Fatalf("%+v", h)
	}
}

// Every host reads only the item set of its own package manager, even when all three sets carry valid
// values with different package counts (dpkg: 1, rpm: 2, pacman: 3).
func TestEachHostReadsOnlyItsOwnPackageSet(t *testing.T) {
	cases := []struct {
		name, os string
		packages int
	}{
		{"debian", debianOS, 1},
		{"rpm", rockyOS, 2},
		{"arch", archOS, 3},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newStaleEnv(t)
			e.src.values["1-"+KeyOS] = c.os
			e.src.values["1-"+KeyRpm] = rpmPkgList
			e.src.values["1-"+KeyRpmUpdates] = rpmUpdates
			e.src.values["1-"+KeyRpmOrigin] = rpmOrigin
			e.src.values["1-"+KeyPacman] = archPacman
			e.src.values["1-"+KeyPacmanUpgradable] = archUpgrade
			if c.name == "arch" { // the dpkg scripts print "@absent" on a host without dpkg: never clean
				e.src.values["1-"+KeyDpkg] = "#pw-v1 dpkg\n@absent\n"
				e.src.values["1-"+KeyUpgradable] = "#pw-v1 apt-upgradable\n@absent\n"
				e.src.values["1-"+KeyOrigin] = "#pw-v1 dpkg-origin\n@absent\n"
			}
			h, s := e.run()
			if h.Packages != c.packages || len(h.StaleItems) != 0 || s.CoverageState != store.StateOK {
				t.Fatalf("packages=%d want %d: %+v %+v\n%s", h.Packages, c.packages, h, s, e.logs)
			}
		})
	}
}

// An Arch host whose pacman items say "@absent" is not covered: never clean, never "nothing to upgrade".
func TestArchHostAbsentPacmanItemsAreNotCovered(t *testing.T) {
	for name, key := range map[string]string{"list": KeyPacman, "upgradable": KeyPacmanUpgradable} {
		t.Run(name, func(t *testing.T) {
			e := newArchEnv(t)
			hdr := "#pw-v1 pacman\n@absent\n"
			if key == KeyPacmanUpgradable {
				hdr = "#pw-v1 pacman-upgradable\n@absent\n"
			}
			e.src.values["1-"+key] = hdr
			_, s := e.run()
			if len(s.TruncatedItems) == 0 || s.CoverageState != store.StateUnknown {
				t.Fatalf("absent must be not covered, not clean: %+v\n%s", s, e.logs)
			}
		})
	}
}
