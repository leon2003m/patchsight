package store

import (
	"context"
	"fmt"
	"testing"
	"time"

	"patchsight/internal/cryptolibs"
	"patchsight/internal/inventory"
)

func cryptoFixture(t *testing.T) *Store {
	t.Helper()
	s := open(t)
	gen := time.Now().UTC()
	lang := func(eco, name, ver string) *inventory.LangScan {
		return &inventory.LangScan{GeneratedAt: gen, Packages: []inventory.LangPackage{{Ecosystem: eco, Name: name, Version: ver, Path: "/x", Count: 1}}}
	}
	ctrOn := func(digest string) []inventory.Container {
		return []inventory.Container{{Name: "app", ImageRef: "registry.example.test/app:1", ImageDigest: digest, State: "running", ScanRef: "registry.example.test/app@" + digest}}
	}
	err := s.ReplaceSnapshot(context.Background(), []HostSnapshot{
		{Name: "host-a", ZabbixID: "1", PackagesAt: time.Now(), TenantID: "t1", Lang: lang("pypi", "cryptography", "41.0.7"), ContainersKnown: true, Containers: ctrOn(digA),
			Packages: []inventory.Package{pkg("libssl3", "3.0.11-1~deb12u2", "openssl"), pkg("openssl", "3.0.11-1~deb12u2", "openssl"), pkg("curl", "7.1", "curl")}},
		{Name: "host-b", ZabbixID: "2", PackagesAt: time.Now(), TenantID: "t1", Lang: lang("npm", "node-forge", "1.3.1"),
			Packages: []inventory.Package{pkg("libssl3", "3.0.13-1~deb12u1", "openssl"), pkg("libgnutls30", "3.7.9-2", "gnutls28"), pkg("openssh-server", "1:9.2p1-2", "openssh")}},
		{Name: "host-c", ZabbixID: "3", PackagesAt: time.Now(), TenantID: "t2", Lang: lang("pypi", "pyOpenSSL", "23.2.0"), ContainersKnown: true, Containers: ctrOn(digB),
			Packages: []inventory.Package{pkg("libssl3", "3.0.11-1~deb12u2", "openssl"), pkg("libssl-dev", "3.0.11-1~deb12u2", "openssl")}},
		// stale list: counted, not read
		{Name: "host-d", ZabbixID: "4", PackagesAt: time.Now(), TenantID: "t1", Stale: []string{keyPackages}, Packages: []inventory.Package{pkg("libssl3", "1.1.1", "openssl")}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	f := func(pkg, inst, id string) Finding {
		return Finding{Pkg: pkg, Installed: inst, VulnID: id, Severity: "HIGH", Status: "affected"}
	}
	if err := s.SaveImageScan(ctx, digA, "registry.example.test/app@"+digA, "db1", 0, []Finding{
		f("libssl3", "3.0.11-1~deb12u2", "CVE-1"), f("libssl3", "3.0.11-1~deb12u2", "CVE-2"), f("bash", "5", "CVE-3"),
		f("golang.org/x/crypto", "v0.14.0", "CVE-4"), f("org.bouncycastle:bcprov-jdk18on", "1.70", "CVE-5")}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveImageScan(ctx, digB, "registry.example.test/app@"+digB, "db1", 0, []Finding{f("libssl3", "3.0.9-r0", "CVE-1")}); err != nil {
		t.Fatal(err)
	}
	return s
}

func cryptoKey(p CryptoLibPage) map[string]CryptoLibRow {
	m := map[string]CryptoLibRow{}
	for _, r := range p.Rows {
		m[r.Kind+"/"+r.Name+"/"+r.Version] = r
	}
	return m
}

func TestCryptoLibrariesMatchingAndCounts(t *testing.T) {
	t.Parallel()
	s := cryptoFixture(t)
	set := cryptolibs.Default()
	pg, err := s.CryptoLibrariesScoped(context.Background(), AllScope, set, CryptoLibFilter{Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	m := cryptoKey(pg)
	for key, want := range map[string][2]int{
		"os/libssl3/3.0.11-1~deb12u2":               {2, 1}, // host-a, host-c; image A
		"os/libssl3/3.0.13-1~deb12u1":               {1, 0},
		"os/libssl3/3.0.9-r0":                       {0, 1}, // image only (apk style)
		"os/openssl/3.0.11-1~deb12u2":               {1, 0},
		"os/libssl-dev/3.0.11-1~deb12u2":            {1, 0},
		"os/libgnutls30/3.7.9-2":                    {1, 0},
		"os/openssh-server/1:9.2p1-2":               {1, 0},
		"pypi/cryptography/41.0.7":                  {1, 0},
		"pypi/pyOpenSSL/23.2.0":                     {1, 0},
		"npm/node-forge/1.3.1":                      {1, 0},
		"golang/golang.org/x/crypto/v0.14.0":        {0, 1},
		"java/org.bouncycastle:bcprov-jdk18on/1.70": {0, 1},
	} {
		r, ok := m[key]
		if !ok || r.Hosts != want[0] || r.Images != want[1] {
			t.Errorf("%s: %+v (want hosts %d images %d)", key, r, want[0], want[1])
		}
	}
	for k := range m {
		if k == "os/curl/7.1" || k == "os/bash/5" {
			t.Errorf("not a crypto library: %s", k)
		}
	}
	if m["os/libssl3/3.0.11-1~deb12u2"].Family != "OpenSSL" || m["pypi/cryptography/41.0.7"].Family != "Python cryptography" {
		t.Errorf("family: %+v", m)
	}
	// host-d is stale: counted, its libssl3 1.1.1 is not read
	if pg.Hosts != 4 || pg.NoDpkgHosts != 1 || m["os/libssl3/1.1.1"].Name != "" {
		t.Errorf("coverage: hosts=%d noDpkg=%d", pg.Hosts, pg.NoDpkgHosts)
	}
	if pg.Images != 2 {
		t.Errorf("images: %d", pg.Images)
	}
	// tenant scope: t2 sees host-c and image B only
	pg, _ = s.CryptoLibrariesScoped(context.Background(), TenantScope("t2"), set, CryptoLibFilter{Limit: 500})
	m = cryptoKey(pg)
	if r := m["os/libssl3/3.0.11-1~deb12u2"]; r.Hosts != 1 || r.Images != 0 || m["pypi/cryptography/41.0.7"].Name != "" || m["os/libssl3/3.0.9-r0"].Images != 1 {
		t.Errorf("tenant: %+v", m)
	}
	if pg, _ = s.CryptoLibrariesScoped(context.Background(), Scope{}, set, CryptoLibFilter{}); pg.Total != 0 {
		t.Errorf("empty scope sees %d", pg.Total)
	}
}

func TestCryptoLibrariesVersionFilterSortPaging(t *testing.T) {
	t.Parallel()
	s := cryptoFixture(t)
	set := cryptolibs.Default()
	ctx := context.Background()
	q := func(text string) CryptoLibFilter {
		return CryptoLibFilter{Query: cryptolibs.ParseQuery(text), Limit: 500}
	}
	names := func(p CryptoLibPage) []string {
		var o []string
		for _, r := range p.Rows {
			o = append(o, r.Name+"@"+r.Version)
		}
		return o
	}
	pg, _ := s.CryptoLibrariesScoped(ctx, AllScope, set, q("libssl3 < 3.0.13"))
	if got := names(pg); len(got) != 2 || pg.Total != 2 || got[0] != "libssl3@3.0.11-1~deb12u2" { // newest first within a name; 3.0.9-r0 is older
		t.Errorf("<: %v", got)
	}
	if pg, _ = s.CryptoLibrariesScoped(ctx, AllScope, set, q("libssl3 <= 3.0.13")); pg.Total != 3 {
		t.Errorf("<=: %v", names(pg))
	}
	if pg, _ = s.CryptoLibrariesScoped(ctx, AllScope, set, q("libssl3 = 3.0.11")); pg.Total != 1 || pg.Rows[0].Hosts != 2 {
		t.Errorf("= upstream: %v", names(pg))
	}
	if pg, _ = s.CryptoLibrariesScoped(ctx, AllScope, set, q("libssl3 3.0.13-1~deb12u1")); pg.Total != 1 {
		t.Errorf("exact full: %v", names(pg))
	}
	if pg, _ = s.CryptoLibrariesScoped(ctx, AllScope, set, q("openssl > 3.0.12")); pg.Total != 2 || pg.Rows[0].Version != "3.0.13-1~deb12u1" { // the family name matches libssl3 and pyOpenSSL 23.2.0
		t.Errorf(">: %v", names(pg))
	}
	if pg, _ = s.CryptoLibrariesScoped(ctx, AllScope, set, q("nope")); pg.Total != 0 {
		t.Errorf("no match: %v", names(pg))
	}

	all, _ := s.CryptoLibrariesScoped(ctx, AllScope, set, CryptoLibFilter{Limit: 500})
	by, _ := s.CryptoLibrariesScoped(ctx, AllScope, set, CryptoLibFilter{Sort: CryptoSortHosts, Desc: true, Limit: 500})
	if by.Rows[0].Hosts != 2 {
		t.Errorf("hosts desc: %+v", by.Rows[0])
	}
	for i := 1; i < len(by.Rows); i++ {
		if by.Rows[i-1].Hosts < by.Rows[i].Hosts {
			t.Fatalf("not sorted at %d", i)
		}
	}
	// paging: pages of 4 cover all rows once, in the order of the full list
	var paged []CryptoLibRow
	for off := 0; off < all.Total; off += 4 {
		p, _ := s.CryptoLibrariesScoped(ctx, AllScope, set, CryptoLibFilter{Sort: CryptoSortName, Limit: 4, Offset: off})
		if p.Total != all.Total || len(p.Rows) > 4 {
			t.Fatalf("page %d: total %d rows %d", off, p.Total, len(p.Rows))
		}
		paged = append(paged, p.Rows...)
	}
	full, _ := s.CryptoLibrariesScoped(ctx, AllScope, set, CryptoLibFilter{Sort: CryptoSortName, Limit: 500})
	if len(paged) != all.Total || fmt.Sprint(paged) != fmt.Sprint(full.Rows) {
		t.Errorf("paging differs: %d vs %d", len(paged), all.Total)
	}
	if p, _ := s.CryptoLibrariesScoped(ctx, AllScope, set, CryptoLibFilter{Offset: 10000}); len(p.Rows) != 0 || p.Total != all.Total {
		t.Errorf("past the end: %+v", p)
	}
	d, _ := s.CryptoLibrariesScoped(ctx, AllScope, set, CryptoLibFilter{Sort: "x; drop", Limit: 500})
	if fmt.Sprint(d.Rows) != fmt.Sprint(all.Rows) {
		t.Errorf("unknown sort key changed the order")
	}
}

func TestCryptoLibraryUsers(t *testing.T) {
	t.Parallel()
	s := cryptoFixture(t)
	set := cryptolibs.Default()
	ctx := context.Background()
	lib := CryptoLibKey{Kind: "os", Name: "libssl3", Version: "3.0.11-1~deb12u2"}
	pg, err := s.CryptoLibraryUsersScoped(ctx, AllScope, set, lib, CryptoUsersFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if pg.Family != "OpenSSL" || pg.Total != 3 || pg.HostN != 2 || pg.ImageN != 1 {
		t.Fatalf("%+v", pg)
	}
	if pg.Rows[0].Type != CryptoUserHost || pg.Rows[0].Name != "host-a" || pg.Rows[2].Type != CryptoUserImage || pg.Rows[2].Digest != digA || pg.Rows[2].Hosts != 1 {
		t.Errorf("rows: %+v", pg.Rows)
	}
	if pg, _ = s.CryptoLibraryUsersScoped(ctx, AllScope, set, lib, CryptoUsersFilter{Sort: CryptoUserSortName, Desc: true, Limit: 1}); pg.Total != 3 || len(pg.Rows) != 1 {
		t.Errorf("page: %+v", pg)
	}
	if pg, _ = s.CryptoLibraryUsersScoped(ctx, TenantScope("t2"), set, lib, CryptoUsersFilter{}); pg.Total != 1 || pg.Rows[0].Name != "host-c" {
		t.Errorf("tenant: %+v", pg)
	}
	if pg, _ = s.CryptoLibraryUsersScoped(ctx, AllScope, set, CryptoLibKey{Kind: "pypi", Name: "cryptography", Version: "41.0.7"}, CryptoUsersFilter{}); pg.Total != 1 || pg.Rows[0].Name != "host-a" {
		t.Errorf("pypi: %+v", pg)
	}
	// not a crypto library: nothing, whatever the data says
	if pg, _ = s.CryptoLibraryUsersScoped(ctx, AllScope, set, CryptoLibKey{Kind: "os", Name: "curl", Version: "7.1"}, CryptoUsersFilter{}); pg.Family != "" || pg.Total != 0 {
		t.Errorf("curl: %+v", pg)
	}
}

func TestCryptoVersionMatches(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		kind, have, op, want string
		ok                   bool
	}{
		{"os", "3.0.11-1~deb12u2", "<", "3.0.13", true},
		{"os", "3.0.13-1", "<", "3.0.13", false},
		{"os", "1:3.0.2-0ubuntu1", "<", "3.0.13", true},
		{"os", "3.1.4-r0", ">=", "3.1.0", true},
		{"os", "3.0.7-24.el9", "=", "3.0.7", true},
		{"os", "1.1.1w-0+deb11u1", "<=", "1.1.1w", true},
		{"pypi", "41.0.7", "<", "42.0.0", true},
		{"pypi", "42.0.5", "<", "42.0.0", false},
		{"pypi", "unknown", "<", "1.0", true},
		{"os", "1.0", "", "", true},
	} {
		if got := CryptoVersionMatches(c.kind, c.have, c.op, c.want); got != c.ok {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

// Crypto libraries of the lockfile ecosystems come from the host lists; the marker row never matches.
func TestCryptoLibrariesLockfileEcosystems(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	lp := func(eco, name, ver string) inventory.LangPackage {
		return inventory.LangPackage{Ecosystem: eco, Name: name, Version: ver, Path: "/srv/x", Count: 1}
	}
	err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "host-a", ZabbixID: "1", PackagesAt: time.Now(), TenantID: "t1",
		Packages: []inventory.Package{pkg("curl", "7.1", "curl")},
		Lang: &inventory.LangScan{GeneratedAt: time.Now().UTC(), Packages: []inventory.LangPackage{
			lp("cargo", "ring", "0.17.5"), lp("cargo", "rustls", "0.21.0"), lp("cargo", "openssl", "0.10.60"), lp("cargo", "serde", "1.0.1"),
			lp("golang", "golang.org/x/crypto", "v0.14.0"), lp("golang", "github.com/pkg/errors", "v0.9.1"),
			lp("maven", "org.bouncycastle:bcprov-jdk18on", "1.70"), lp("maven", "org.apache.commons:commons-lang3", "3.12.0"),
			lp("cargo", "unparsed-lockfile", "unknown"), lp("golang", "unparsed-lockfile", "unknown"), lp("maven", "unparsed-lockfile", "unknown")}}}})
	if err != nil {
		t.Fatal(err)
	}
	set := cryptolibs.Default()
	pg, err := s.CryptoLibrariesScoped(ctx, AllScope, set, CryptoLibFilter{Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	m := cryptoKey(pg)
	for key, fam := range map[string]string{
		"cargo/ring/0.17.5":                         "Rust crypto",
		"cargo/rustls/0.21.0":                       "Rust crypto",
		"cargo/openssl/0.10.60":                     "OpenSSL",
		"golang/golang.org/x/crypto/v0.14.0":        "Go crypto",
		"java/org.bouncycastle:bcprov-jdk18on/1.70": "Bouncy Castle",
	} {
		if r, ok := m[key]; !ok || r.Hosts != 1 || r.Family != fam {
			t.Errorf("%s: %+v (want family %s)", key, r, fam)
		}
	}
	if len(m) != 5 {
		t.Errorf("rows: %+v", m)
	}
	us, err := s.CryptoLibraryUsersScoped(ctx, AllScope, set, CryptoLibKey{Kind: "java", Name: "org.bouncycastle:bcprov-jdk18on", Version: "1.70"}, CryptoUsersFilter{})
	if err != nil || us.HostN != 1 || us.Rows[0].Name != "host-a" {
		t.Errorf("users: %+v %v", us, err)
	}
	us, err = s.CryptoLibraryUsersScoped(ctx, AllScope, set, CryptoLibKey{Kind: "cargo", Name: "ring", Version: "0.17.5"}, CryptoUsersFilter{})
	if err != nil || us.HostN != 1 {
		t.Errorf("cargo users: %+v %v", us, err)
	}
}
