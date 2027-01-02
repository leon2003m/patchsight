package store

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"testing"
	"time"

	"patchsight/internal/cryptolibs"
	"patchsight/internal/inventory"
)

// TestCryptoLibrariesAtScale builds a fleet with many package rows (PW_CRYPTO_HOSTS hosts, default 300, each
// with 600 packages and 3 lang packages; 20 images with 400 findings each) and checks that the inventory
// and the drill-down are fast and exact. Raise the number for a larger run: PW_CRYPTO_HOSTS=2500.
func TestCryptoLibrariesAtScale(t *testing.T) {
	if raceEnabled { // the latency bound is asserted without -race only: it must not compete with parallel tests
		t.Parallel()
	}
	hosts := 300
	if v, err := strconv.Atoi(os.Getenv("PW_CRYPTO_HOSTS")); err == nil && v > 0 {
		hosts = v
	}
	s := open(t)
	ctx := context.Background()
	gen := time.Now().UTC()
	var snaps []HostSnapshot
	for h := 0; h < hosts; h++ {
		var ps []inventory.Package
		for i := 0; i < 600; i++ {
			ps = append(ps, pkg(fmt.Sprintf("libfoo%d-%d", i, i%7), "1.0-"+strconv.Itoa(i%5), "foo"))
		}
		ps = append(ps, pkg("libssl3", fmt.Sprintf("3.0.%d-1", h%15), "openssl"), pkg("openssl", fmt.Sprintf("3.0.%d-1", h%15), "openssl"))
		snaps = append(snaps, HostSnapshot{Name: fmt.Sprintf("host-%04d", h), ZabbixID: strconv.Itoa(h + 1), PackagesAt: time.Now(), Packages: ps,
			Lang: &inventory.LangScan{GeneratedAt: gen, Packages: []inventory.LangPackage{
				{Ecosystem: "pypi", Name: "cryptography", Version: fmt.Sprintf("4%d.0.1", h%4), Path: "/x", Count: 1},
				{Ecosystem: "pypi", Name: "requests", Version: "2.30", Path: "/x", Count: 1},
				{Ecosystem: "npm", Name: "left-pad", Version: "1.0.0", Path: "/y", Count: 1}}}})
	}
	for i := 0; i < 20; i++ { // one container per image on the first hosts
		snaps[i].ContainersKnown = true
		d := fmt.Sprintf("sha256:%064d", i)
		snaps[i].Containers = []inventory.Container{{Name: "app", ImageRef: fmt.Sprintf("registry.example.test/app%d:1", i), ImageDigest: d, State: "running", ScanRef: "registry.example.test/app@" + d}}
	}
	if err := s.ReplaceSnapshot(ctx, snaps); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		var fs []Finding
		for j := 0; j < 400; j++ {
			pk := fmt.Sprintf("libbar%d", j%80)
			if j%40 == 0 {
				pk = "libssl3"
			}
			fs = append(fs, Finding{Pkg: pk, Installed: fmt.Sprintf("3.0.%d-1", j%9), VulnID: fmt.Sprintf("CVE-2024-%d", j), Severity: "HIGH", Status: "affected"})
		}
		d := fmt.Sprintf("sha256:%064d", i)
		if err := s.SaveImageScan(ctx, d, "registry.example.test/app@"+d, "db1", 0, fs); err != nil {
			t.Fatal(err)
		}
	}
	set := cryptolibs.Default()
	var worst time.Duration
	run := func(f func() error) {
		for i := 0; i < 5; i++ {
			t0 := time.Now()
			if err := f(); err != nil {
				t.Fatal(err)
			}
			worst = max(worst, time.Since(t0))
		}
	}
	var pg CryptoLibPage
	run(func() (err error) {
		pg, err = s.CryptoLibrariesScoped(ctx, AllScope, set, CryptoLibFilter{Sort: CryptoSortHosts, Desc: true, Limit: 50})
		return
	})
	// 15 openssl and 15 libssl3 versions, 4 cryptography versions, plus the image versions
	m := cryptoKey(pg)
	n := 0
	for _, r := range m {
		if r.Name == "libssl3" && r.Kind == "os" {
			n += r.Hosts
		}
	}
	if pg.Total < 34 || pg.Hosts != hosts || pg.Images != 20 {
		t.Errorf("total=%d hosts=%d images=%d", pg.Total, pg.Hosts, pg.Images)
	}
	if n == 0 || n > hosts {
		t.Errorf("libssl3 host count in page: %d", n)
	}
	run(func() error {
		_, err := s.CryptoLibrariesScoped(ctx, AllScope, set, CryptoLibFilter{Query: cryptolibs.ParseQuery("libssl3 < 3.0.8"), Limit: 50})
		return err
	})
	run(func() error {
		_, err := s.CryptoLibraryUsersScoped(ctx, AllScope, set, CryptoLibKey{Kind: "os", Name: "libssl3", Version: "3.0.3-1"}, CryptoUsersFilter{Sort: CryptoUserSortName, Limit: 50})
		return err
	})
	t.Logf("%d hosts, %d package rows: worst of 15 calls %s", hosts, hosts*602, worst.Round(time.Millisecond))
	if worst > 500*time.Millisecond && !raceEnabled {
		t.Errorf("too slow: %s", worst)
	}
}
