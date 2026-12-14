package store

import (
	"context"
	"testing"
	"time"

	"patchsight/internal/cryptolibs"
	"patchsight/internal/inventory"
)

// Each row is a pair where the dpkg rules give another answer than the rules of the host family.
func TestVersionOrderForOSFamilyRules(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, os, a, b string
		want           int // the family order of (a, b)
	}{
		{"apk: _rc is before the release", "alpine", "1.2_rc1", "1.2", -1},
		{"apk: _p is after _rc", "alpine", "1.2.3_p1", "1.2.3_rc1", 1},
		{"rpm: ^ is before a later segment", "rocky", "2.0^20240101", "2.0.1", -1},
		{"rpm: _ is only a separator", "redhat", "1.0_1", "1.0.1", 0},
		{"rpm (suse): ^ is before a later segment", "sles", "2.0^20240101", "2.0.1", -1},
		{"rpm (fedora)", "fedora", "2.0^20240101", "2.0.1", -1},
		{"pacman: an alpha suffix is older", "arch", "1.0a", "1.0", -1},
		{"pacman: rc in pkgver is older", "arch", "1.0rc1-1", "1.0-1", -1},
	} {
		got := VersionOrderForOS(c.os)(c.a, c.b)
		if got != c.want {
			t.Errorf("%s: %s %q vs %q: got %d, want %d", c.name, c.os, c.a, c.b, got, c.want)
		}
		if deb := CompareDebVersions(c.a, c.b); deb == c.want {
			t.Errorf("%s: the dpkg order gives the same answer (%d), the row proves nothing", c.name, deb)
		}
	}
}

func TestVersionOrderForOSUnknownKeepsDpkg(t *testing.T) {
	t.Parallel()
	for _, id := range []string{"", "debian", "ubuntu", "plan9", "gentoo"} {
		o := VersionOrderForOS(id)
		for _, p := range [][2]string{{"1.2_rc1", "1.2"}, {"1:1.0-1", "2.0-1"}, {"1.0~rc1", "1.0"}} {
			if o(p[0], p[1]) != CompareDebVersions(p[0], p[1]) {
				t.Errorf("os %q %v: not the dpkg order", id, p)
			}
		}
	}
}

func TestPickVersionUsesHostOrder(t *testing.T) {
	t.Parallel()
	set := map[string]bool{"1.2_rc1": true, "1.2": true}
	if got := pickVersion(set, 1, VersionOrderForOS("alpine")); got != "1.2" {
		t.Errorf("alpine highest: %q", got)
	}
	if got := pickVersion(set, 1, nil); got != "1.2_rc1" { // dpkg order, the old answer
		t.Errorf("default highest: %q", got)
	}
	if got := pickVersion(set, -1, VersionOrderForOS("alpine")); got != "1.2_rc1" {
		t.Errorf("alpine lowest: %q", got)
	}
}

func TestHostAptsCandidatesUseHostOrder(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	ctx := context.Background()
	up := []inventory.Upgradable{
		{Name: "zlib", Current: "1.2_rc0", Candidate: "1.2_rc1"},
		{Name: "zlib", Current: "1.2_rc0", Candidate: "1.2"}, // second arch: the highest wins
	}
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{
		{Name: "alp", ZabbixID: "1", PackagesAt: time.Now(), OS: inventory.OS{ID: "alpine", Version: "3.20"}, Upgradable: up},
		{Name: "deb", ZabbixID: "2", PackagesAt: time.Now(), OS: inventory.OS{ID: "debian", Version: "12"}, Upgradable: up},
	}); err != nil {
		t.Fatal(err)
	}
	m, err := e.s.HostApts(ctx, []string{"alp", "deb"})
	if err != nil {
		t.Fatal(err)
	}
	if got := m["alp"].Candidates["zlib"]; got != "1.2" {
		t.Errorf("alpine: %q, want 1.2 (an _rc is older than the release)", got)
	}
	if got := m["deb"].Candidates["zlib"]; got != "1.2_rc1" {
		t.Errorf("debian keeps its order: %q", got)
	}
	os, err := e.s.HostVersionOrdersScoped(ctx, AllScope, []string{"alp", "deb", "ghost"})
	if err != nil || os["alp"]("1.2_rc1", "1.2") != -1 || os["deb"]("1.2_rc1", "1.2") != 1 || os["ghost"]("1.2_rc1", "1.2") != 1 {
		t.Errorf("HostVersionOrdersScoped: %v", err)
	}
}

func TestCryptoVersionQueryUsesHostFamily(t *testing.T) {
	t.Parallel()
	s := open(t)
	if err := s.ReplaceSnapshot(context.Background(), []HostSnapshot{
		{Name: "alp", ZabbixID: "1", PackagesAt: time.Now(), OS: inventory.OS{ID: "alpine", Version: "3.20"},
			Packages: []inventory.Package{pkg("libssl3", "3.0.12_rc1-r0", "openssl")}},
		{Name: "deb", ZabbixID: "2", PackagesAt: time.Now(), OS: inventory.OS{ID: "debian", Version: "12"},
			Packages: []inventory.Package{pkg("libssl3", "3.0.12~rc1-1", "openssl")}},
		{Name: "unk", ZabbixID: "3", PackagesAt: time.Now(), Packages: []inventory.Package{pkg("libssl3", "3.0.12_rc2", "openssl")}},
	}); err != nil {
		t.Fatal(err)
	}
	pg, err := s.CryptoLibrariesScoped(context.Background(), AllScope, cryptolibs.Default(),
		CryptoLibFilter{Query: cryptolibs.ParseQuery("libssl3 < 3.0.12"), Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	m := cryptoKey(pg)
	// Alpine: 3.0.12_rc1 is before 3.0.12 (dpkg would say after); dpkg: ~rc1 is before; unknown os: dpkg rules, _rc2 is after
	for key, want := range map[string]bool{"os/libssl3/3.0.12_rc1-r0": true, "os/libssl3/3.0.12~rc1-1": true, "os/libssl3/3.0.12_rc2": false} {
		if _, ok := m[key]; ok != want {
			t.Errorf("%s: in result %v, want %v", key, ok, want)
		}
	}
}
