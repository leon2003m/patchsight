// Package perffix builds a realistic fleet in a store through the store's real
// write paths. TEST-ONLY SUPPORT: it exists for the performance tests and
// benchmarks (store, web, mcpapi); no production code imports it.
package perffix

import (
	"context"
	"fmt"
	"math/rand"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// Config sizes the fleet. Default() is the 200-host production shape.
type Config struct {
	Hosts                  int
	Seed                   int64
	MinPkgs, MaxPkgs       int // dpkg packages per host
	MinFind, MaxFind       int // package findings per host
	DockerShare            float64
	Images                 int
	MinImgFind, MaxImgFind int
	Assets                 int
	// VEXShare is the part of the image findings that carry a maintainer VEX
	// statement "not_affected" (0 = none; decided without the random source, so a
	// fleet of the same seed has the same other data).
	VEXShare float64
}

// Default is the 200-host fleet.
func Default() Config {
	return Config{Hosts: 200, Seed: 1, MinPkgs: 800, MaxPkgs: 3000, MinFind: 300, MaxFind: 2500,
		DockerShare: 0.6, Images: 80, MinImgFind: 50, MaxImgFind: 800, Assets: 50}
}

// Small is a quick fleet for the always-on test.
func Small() Config {
	return Config{Hosts: 30, Seed: 1, MinPkgs: 300, MaxPkgs: 900, MinFind: 100, MaxFind: 500,
		DockerShare: 0.6, Images: 20, MinImgFind: 20, MaxImgFind: 150, Assets: 10}
}

// Fleet describes what was built.
type Fleet struct {
	Hosts                        []string
	Tenants                      []string
	Packages, Findings, ImgFinds int
	Proposals                    int
	SampleCVE, SampleImageCVE    string
	SampleImage, SampleHost      string
	SampleProposal               int64
	SampleHostWithImages         string
}

const universe = 3600

var sevs = []string{"LOW", "LOW", "LOW", "MEDIUM", "MEDIUM", "MEDIUM", "HIGH", "CRITICAL"}
var impacts = []string{"dos", "info-leak", "other", "code-exec", "privesc", "memory-corruption", "auth-bypass", "unknown"}
var vectors = []string{"network", "local", "local", "adjacent", "unknown", "physical"}

func cveID(n int) string { return fmt.Sprintf("CVE-%d-%04d", 2019+n%8, n) }

func pkgName(i int) string {
	if i == 0 {
		return "openssl"
	}
	return fmt.Sprintf("libpkg%04d", i)
}
func srcName(i int) string { return fmt.Sprintf("src%04d", i/2) }

func between(r *rand.Rand, lo, hi int) int { return lo + r.Intn(hi-lo+1) }

type hostPlan struct {
	name, tenant string
	pkgs         []int
	vers         map[int]int
	finds        []store.Finding
}

type img struct {
	digest, repo, scanRef string
	finds                 []store.Finding
}

// Build fills st.
func Build(ctx context.Context, st *store.Store, c Config) (Fleet, error) {
	r := rand.New(rand.NewSource(c.Seed)) // #nosec G404 -- a reproducible test fixture, not a secret
	fl := Fleet{Tenants: []string{"t1", "t2", "t3"}}
	imgs := make([]img, c.Images)
	for i := range imgs {
		d := fmt.Sprintf("sha256:%064x", 0xabcdef0000+i)
		repo := fmt.Sprintf("registry.example.org/team%d/app%02d", i%5, i)
		imgs[i] = img{digest: d, repo: repo, scanRef: repo + "@" + d}
		n := between(r, c.MinImgFind, c.MaxImgFind)
		seen := map[string]bool{}
		for j := 0; j < n; j++ {
			k := r.Intn(universe)
			f := store.Finding{Pkg: fmt.Sprintf("imglib%04d", k), Installed: "1.0", VulnID: cveID(5000 + k*2 + j%2),
				Severity: sevs[r.Intn(len(sevs))], Status: "affected", FixedVersion: []string{"", "", "1.1"}[r.Intn(3)],
				Title: "image vuln", AttackVector: vectors[r.Intn(len(vectors))], Impact: impacts[r.Intn(len(impacts))],
				RemoteUnauth: r.Intn(10) == 0, PrivRequired: "none"}
			if seen[f.Pkg+f.VulnID] {
				continue
			}
			seen[f.Pkg+f.VulnID] = true
			if c.VEXShare > 0 && float64((i*7919+j*31)%100) < c.VEXShare*100 {
				f.VexStatus, f.VexStatement, f.VexSource = "not_affected", "vulnerable_code_not_present", "OpenVEX"
			}
			imgs[i].finds = append(imgs[i].finds, f)
		}
	}
	var snaps []store.HostSnapshot
	var plans []hostPlan
	for i := 0; i < c.Hosts; i++ {
		hp := hostPlan{name: fmt.Sprintf("host%03d.example.org", i), vers: map[int]int{}}
		if i%10 != 0 { // 10% untenanted
			hp.tenant = fl.Tenants[i%3]
		}
		n := between(r, c.MinPkgs, c.MaxPkgs)
		core := min(c.MinPkgs, universe)
		for p := 0; p < core; p++ {
			hp.pkgs = append(hp.pkgs, p)
		}
		for _, p := range r.Perm(universe - core)[:max(0, min(n-core, universe-core))] {
			hp.pkgs = append(hp.pkgs, core+p)
		}
		var ps []inventory.Package
		for _, p := range hp.pkgs {
			v := (i + p) % 3
			hp.vers[p] = v
			ver := fmt.Sprintf("1.%d-1+deb12u%d", p%7, v)
			ps = append(ps, inventory.Package{Name: pkgName(p), Version: ver, Arch: "amd64", SourceName: srcName(p), SourceVersion: ver})
		}
		fl.Packages += len(ps)
		sn := store.HostSnapshot{Name: hp.name, ZabbixID: fmt.Sprint(1000 + i), TenantID: hp.tenant, IPs: []string{fmt.Sprintf("10.%d.%d.%d", i%3, i/250, i%250+1)},
			OS: inventory.OS{ID: "debian", Version: "12", Pretty: "Debian GNU/Linux 12"}, Packages: ps, PackagesAt: time.Now().Add(-time.Hour),
			Upgradable: []inventory.Upgradable{{Name: pkgName(1), Current: "1.1-1+deb12u0", Candidate: "1.1-1+deb12u9", OriginSuite: "stable-security"}},
			Origin:     &inventory.Origins{Known: true, Packages: []inventory.OutOfDistro{{Name: "vendor-agent", Version: "3", Origin: "vendor"}}},
		}
		if i%5 == 0 { // left over from an older release: only dpkg's status file knows these versions
			for _, p := range hp.pkgs[8:min(len(hp.pkgs), 40)] {
				sn.Origin.Packages = append(sn.Origin.Packages, inventory.OutOfDistro{Name: pkgName(p), Version: fmt.Sprintf("1.%d-1+deb12u%d", p%7, hp.vers[p]), Origin: "dpkg-status"})
			}
		}
		if i%4 == 0 {
			sn.Files = &inventory.Result[string]{Items: []string{"/opt/a/bin", "/usr/local/bin/x", "/srv/app.jar"}}
			sn.Procs = &inventory.Result[string]{Items: []string{"/opt/a/run", "/tmp/.x"}}
		}
		if r.Float64() < c.DockerShare {
			nc := between(r, 3, 15)
			for j := 0; j < nc; j++ {
				m := imgs[r.Intn(len(imgs))]
				sn.Containers = append(sn.Containers, inventory.Container{Name: fmt.Sprintf("ctr-%d-%d", i, j), ImageRef: m.repo + ":latest",
					ImageDigest: m.digest, ScanRef: m.scanRef, State: "running", ComposeProject: fmt.Sprintf("proj%d", j%3)})
			}
			sn.ContainersKnown = true
			if fl.SampleHostWithImages == "" {
				fl.SampleHostWithImages = hp.name
			}
		}
		target := between(r, c.MinFind, c.MaxFind)
		seen := map[string]bool{}
		for len(hp.finds) < target {
			p := hp.pkgs[r.Intn(len(hp.pkgs))]
			j := r.Intn(3)
			if seen[fmt.Sprint(p, j)] {
				if len(seen) >= len(hp.pkgs)*3 {
					break
				}
				continue
			}
			seen[fmt.Sprint(p, j)] = true
			fixed, status := "", "affected"
			if (p+j)%5 == 0 {
				fixed, status = fmt.Sprintf("1.%d-1+deb12u9", p%7), "fixed"
			} else if (p+j)%3 == 0 {
				status = "will_not_fix"
			}
			ver := fmt.Sprintf("1.%d-1+deb12u%d", p%7, hp.vers[p])
			hp.finds = append(hp.finds, store.Finding{Pkg: pkgName(p), Installed: ver, VulnID: cveID(p*3 + j), Severity: sevs[(p+j)%len(sevs)],
				FixedVersion: fixed, Status: status, Title: "vulnerability in " + srcName(p), URL: "https://avd.example/" + cveID(p*3+j),
				AttackVector: vectors[(p+j)%len(vectors)], PrivRequired: "none", UserInteraction: "none", Impact: impacts[(p*7+j)%len(impacts)],
				RemoteUnauth: (p+j)%9 == 0, SourceName: srcName(p), SourceVersion: ver, Description: "advisory text for " + cveID(p*3+j)})
		}
		snaps = append(snaps, sn)
		plans = append(plans, hp)
		fl.Hosts = append(fl.Hosts, hp.name)
	}
	if err := st.ReplaceSnapshot(ctx, snaps); err != nil {
		return fl, err
	}
	for _, hp := range plans {
		if err := st.SaveScan(ctx, hp.name, "h"+hp.name, "db1", hp.finds); err != nil {
			return fl, err
		}
		fl.Findings += len(hp.finds)
	}
	for _, m := range imgs {
		if err := st.SaveImageScan(ctx, m.digest, m.scanRef, "db1", 0, m.finds); err != nil {
			return fl, err
		}
		fl.ImgFinds += len(m.finds)
	}
	fl.SampleCVE = cveID(0)
	fl.SampleImageCVE = imgs[0].finds[0].VulnID
	fl.SampleImage = imgs[0].repo
	fl.SampleHost = fl.Hosts[1]
	// proposals: round 1 opens one per host with fixable findings; for every second
	// host a newer package list then verifies the fix and new findings open a second one.
	for _, hp := range plans {
		if err := st.SyncProposals(ctx, hp.name, ""); err != nil {
			return fl, err
		}
	}
	later := time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
	for k, hp := range plans {
		if k%2 != 0 {
			continue
		}
		var rest []store.Finding
		for _, f := range hp.finds {
			if f.FixedVersion == "" {
				rest = append(rest, f)
			}
		}
		if err := st.SaveScan(ctx, hp.name, "h2"+hp.name, "db1", rest); err != nil {
			return fl, err
		}
		if err := st.SyncProposals(ctx, hp.name, later); err != nil {
			return fl, err
		}
		if err := st.SaveScan(ctx, hp.name, "h3"+hp.name, "db1", hp.finds); err != nil {
			return fl, err
		}
		if err := st.SyncProposals(ctx, hp.name, ""); err != nil {
			return fl, err
		}
	}
	ps, err := st.ListProposals(ctx, 100000)
	if err != nil {
		return fl, err
	}
	fl.Proposals = len(ps)
	if len(ps) > 0 {
		fl.SampleProposal = ps[0].ID
	}
	for k := 0; k < 60 && k < len(plans); k++ {
		hp := plans[k]
		for _, f := range hp.finds[:3] {
			if _, err := st.AssessScoped(ctx, store.AllScope, "perf@x", store.AssessInput{Host: hp.name, VulnID: f.VulnID, State: store.AssessNotAffected,
				Justification: store.Justifications[0], Note: "not reachable"}); err != nil {
				return fl, err
			}
		}
	}
	var assets []store.AssetRow
	for i := 0; i < c.Assets; i++ {
		assets = append(assets, store.AssetRow{ID: fmt.Sprintf("asset%02d", i), TenantID: fl.Tenants[i%3], Kind: "manual", Name: fmt.Sprintf("Asset %d", i),
			CPEVendor: "vendor", CPEProduct: fmt.Sprintf("prod%d", i), VersionSource: "none", Owner: "ops", ReviewDays: 90})
	}
	if err := st.SyncAssets(ctx, assets); err != nil {
		return fl, err
	}
	for i := 0; i < c.Assets; i++ {
		var fs []store.AssetFinding
		for j := 0; j < 1+i%6; j++ {
			fs = append(fs, store.AssetFinding{AssetID: assets[i].ID, VulnID: cveID(9000 + i*10 + j), Source: "nvd", State: store.AssetAffected, Severity: "HIGH", Reason: "version in range", KEV: j == 0 && i%7 == 0})
		}
		if err := st.ReplaceAssetFindings(ctx, assets[i].ID, fs); err != nil {
			return fl, err
		}
	}
	return fl, nil
}
