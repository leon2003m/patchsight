// Package scalegen fills a store with a synthetic fleet at a configurable scale
// (up to 1.5 million findings) through the store's real write paths, and times
// those writes. It exists for the scale benchmark (make scalebench); production
// code never imports it.
//
// Shape of the data: package names follow a Zipf distribution (a few packages
// are on every host), CVEs are attached to packages in proportion to how many
// hosts run them, container images vary from tens to thousands of findings
// (a few very large ones), severities, fix state, KEV and EPSS are mixed.
package scalegen

import (
	"context"
	"fmt"
	"math"
	"math/rand"
	"sort"
	"strconv"
	"syscall"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/proprank"
	"patchsight/internal/store"
)

// Spec sizes the fleet. Use ForFindings for the standard scales.
type Spec struct {
	Name     string
	Findings int // host plus container image findings, approximately
	Hosts    int
	Catalog  int // distinct package names offered
	Images   int
	// HostShare is the part of Findings that are host package findings.
	HostShare float64
	Seed      int64
	// ProposalRounds is how many rounds of proposal history SeedProposals runs
	// (0 = none: every host keeps the one open proposal that SyncProposals made).
	ProposalRounds int
}

// ForFindings derives the standard shape: 1.5M findings = 500 hosts, 100k
// package catalog, 1250 images; 60k findings = 20 hosts, 4k catalog, 50 images.
func ForFindings(name string, n int) Spec {
	return Spec{Name: name, Findings: n, Hosts: max(5, n/3000), Catalog: max(500, n/15),
		Images: max(10, n/1200), HostShare: 0.4, Seed: 1}
}

// Meta describes what was built (stored as JSON next to the database).
type Meta struct {
	Spec          Spec
	Hosts         int
	Packages      int // rows of the packages table
	DistinctPkgs  int
	HostFindings  int
	ImageFindings int
	CVEs          int
	Images        int
	Containers    int
	Proposals     int
	BigHost       string // the host with the most findings
	BigHostFinds  int
	BigImage      string // digest of the largest image
	BigImageFinds int
	CommonPkg     string // on (nearly) every host
	MidPkg        string // on a fraction of the hosts
	CommonCVE     string // the CVE found on the most hosts
	Timings       map[string]time.Duration
	// Findings sample, for the re-scan write path.
	BigHostScan  []store.Finding
	Snapshots    []store.HostSnapshot `json:"-"`
	BigImageScan []store.Finding
	// TypicalHostScan is the scan of a host of median size (for the new-host measurement).
	TypicalHostScan []store.Finding `json:"-"`
	TypicalHostPkgs int             `json:"-"`
}

// Tenants are the tenant ids the generated hosts are spread over; every fifth
// host has none (it is only in the '*' scope).
var Tenants = []string{"tenant-a", "tenant-b", "tenant-c", "tenant-d"}

func tenantOf(i int) string {
	if i%5 == 4 {
		return ""
	}
	return Tenants[i%5]
}

var realNames = []string{"libc6", "libssl3", "openssl", "zlib1g", "bash", "systemd", "libsystemd0", "curl", "libcurl4",
	"linux-image-amd64", "libxml2", "libgnutls30", "sudo", "openssh-server", "glibc-source", "perl-base", "libsqlite3-0",
	"python3.11", "libpcre2-8-0", "tar", "util-linux", "libexpat1", "libgcrypt20", "gnupg", "apt", "dpkg", "libtiff6", "libpng16-16"}

func pkgName(i int) string {
	if i < len(realNames) {
		return realNames[i]
	}
	return fmt.Sprintf("libpkg%05d", i)
}

// srcName groups three consecutive binaries into one source package.
func srcName(i int) string {
	if i < len(realNames) {
		return realNames[i]
	}
	return fmt.Sprintf("src%05d", i/3)
}

func ver(i, v int) string { return fmt.Sprintf("1.%d.%d-1+deb12u%d", i%9, i%31, v) }

var sevNames = []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}
var sevCum = []float64{0.05, 0.30, 0.80, 0.95, 1.0}
var impacts = []string{"code-exec", "auth-bypass", "privesc", "memory-corruption", "info-leak", "dos", "other", "unknown"}
var impactCum = []float64{0.08, 0.12, 0.25, 0.40, 0.55, 0.80, 0.92, 1.0}
var vectors = []string{"network", "local", "adjacent", "physical", "unknown"}
var vectorCum = []float64{0.55, 0.88, 0.93, 0.95, 1.0}

func pick(r *rand.Rand, cum []float64) int {
	x := r.Float64()
	for i, c := range cum {
		if x < c {
			return i
		}
	}
	return len(cum) - 1
}

type cve struct {
	id       string
	sev      string
	fixed    bool
	status   string
	vector   string
	impact   string
	remote   bool
	pkgs     []int // binaries it affects (indexes into the catalog)
	hostHits int
}

func (c *cve) finding(pkg, v int) store.Finding {
	f := store.Finding{Pkg: pkgName(pkg), Installed: ver(pkg, v), VulnID: c.id, Severity: c.sev, Status: c.status,
		Title: "Vulnerability in " + srcName(pkg) + " allows a crafted input to cause harm", URL: "https://avd.example/nvd/" + c.id,
		AttackVector: c.vector, PrivRequired: "none", UserInteraction: "none", Impact: c.impact, RemoteUnauth: c.remote,
		SourceName: srcName(pkg), SourceVersion: ver(pkg, v)}
	if c.fixed {
		f.FixedVersion = ver(pkg, 2)
	}
	return f
}

// Build fills the empty store st and returns what it built. The timings of the
// write paths (snapshot, per-host scan, per-image scan, proposal sync) are in
// Meta.Timings.
func Build(ctx context.Context, st *store.Store, sp Spec, logf func(string, ...any)) (*Meta, error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	r := rand.New(rand.NewSource(sp.Seed)) // #nosec G404 -- reproducible fixture, not a secret
	tm := map[string]time.Duration{}
	m := &Meta{Spec: sp, Timings: tm, CommonPkg: pkgName(0), MidPkg: "libxml2"}
	t0 := time.Now()

	// 1. Which packages each host has. 70% Zipf draws (shared head), 30% uniform
	// (long tail), so the distinct count grows with the fleet.
	zipf := rand.NewZipf(r, 1.07, 4, zmax(sp.Catalog))
	avg := 150 + sp.Catalog/300
	type hostPlan struct {
		name string
		pkgs []int
		vers map[int]int
	}
	plans := make([]*hostPlan, sp.Hosts)
	hc := make([][3]int, sp.Catalog) // hosts running package p at version v
	for i := range plans {
		hp := &hostPlan{name: fmt.Sprintf("host%04d.example.org", i), vers: map[int]int{}}
		n := avg/2 + r.Intn(avg+1)
		if i == 0 {
			n = avg * 3 // one big host
		}
		for tries := 0; len(hp.pkgs) < n && tries < n*20; tries++ {
			var p int
			if r.Float64() < 0.7 {
				p = zi(zipf)
			} else {
				p = r.Intn(sp.Catalog)
			}
			if _, ok := hp.vers[p]; ok {
				continue
			}
			v := pick(r, []float64{0.35, 0.70, 1.0})
			hp.vers[p] = v
			hp.pkgs = append(hp.pkgs, p)
			hc[p][v]++
		}
		sort.Ints(hp.pkgs)
		plans[i] = hp
	}
	distinct := 0
	for p := range hc {
		if hc[p][0]+hc[p][1]+hc[p][2] > 0 {
			distinct++
		}
	}
	m.DistinctPkgs = distinct

	// 2. CVEs, attached to packages in proportion to the hosts that run them,
	// until the host finding target is reached.
	cum := make([]float64, sp.Catalog)
	tot := 0.0
	for p := range hc {
		tot += float64(hc[p][0] + hc[p][1] + hc[p][2])
		cum[p] = tot
	}
	var present []int
	for p := range hc {
		if hc[p][0]+hc[p][1]+hc[p][2] > 0 {
			present = append(present, p)
		}
	}
	hostTarget := int(float64(sp.Findings) * sp.HostShare)
	var cves []*cve
	pkgCVEs := map[int][]*cve{}
	hits := 0
	for hits < hostTarget {
		var p int
		if r.Float64() < 0.3 { // widely deployed packages collect more CVEs
			p = sort.SearchFloat64s(cum, r.Float64()*tot)
		} else { // any package that some host runs
			p = present[r.Intn(len(present))]
		}
		if p >= sp.Catalog {
			p = sp.Catalog - 1
		}
		n := len(cves)
		c := &cve{id: fmt.Sprintf("CVE-%d-%05d", 2015+n%11, 1000+n)}
		c.sev = sevNames[pick(r, sevCum)]
		c.fixed = r.Float64() < 0.65
		switch {
		case c.fixed:
			c.status = "fixed"
		case r.Float64() < 0.5:
			c.status = "will_not_fix"
		default:
			c.status = "affected"
		}
		c.vector = vectors[pick(r, vectorCum)]
		c.impact = impacts[pick(r, impactCum)]
		c.remote = c.vector == "network" && r.Float64() < 0.4
		c.pkgs = []int{p}
		for s := p - p%3; s < p-p%3+3 && s < sp.Catalog && p >= len(realNames); s++ { // siblings of the source package
			if s != p && r.Float64() < 0.4 {
				c.pkgs = append(c.pkgs, s)
			}
		}
		for _, q := range c.pkgs {
			pkgCVEs[q] = append(pkgCVEs[q], c)
			for v := 0; v < 3; v++ {
				if !c.fixed || v < 2 {
					c.hostHits += hc[q][v]
					hits += hc[q][v]
				}
			}
		}
		cves = append(cves, c)
	}
	hostCVEs := len(cves)
	// Image-only CVEs (packages the hosts do not run), so the pool is wider.
	extra := sp.Findings * 6 / 10 / 60
	for i := 0; i < extra; i++ {
		n := len(cves)
		p := zi(zipf)
		c := &cve{id: fmt.Sprintf("CVE-%d-%05d", 2015+n%11, 1000+n), sev: sevNames[pick(r, sevCum)], fixed: r.Float64() < 0.65,
			vector: vectors[pick(r, vectorCum)], impact: impacts[pick(r, impactCum)], pkgs: []int{p}}
		c.remote = c.vector == "network" && r.Float64() < 0.4
		c.status = "affected"
		if c.fixed {
			c.status = "fixed"
		}
		cves = append(cves, c)
	}
	m.CVEs = len(cves)
	logf("plan: %d hosts, %d distinct packages, %d CVEs (%d host-side)", sp.Hosts, distinct, len(cves), hostCVEs)
	tm["plan"] = time.Since(t0)

	// 3. Images: lognormal sizes, a few huge ones, drawn from the CVE pool.
	imgTarget := sp.Findings - hits
	if imgTarget < 0 {
		imgTarget = 0
	}
	sizes := make([]int, sp.Images)
	sum := 0.0
	raw := make([]float64, sp.Images)
	for i := range raw {
		raw[i] = math.Exp(r.NormFloat64() * 1.0)
		sum += raw[i]
	}
	maxN := len(cves) * 9 / 10
	huge := min(15000, max(50, sp.Findings/100))
	for i := range sizes {
		sizes[i] = max(5, min(maxN, int(raw[i]/sum*float64(imgTarget)*0.85)))
	}
	for i := 0; i < min(6, sp.Images); i++ {
		sizes[i] = min(maxN, huge/(1+i/3)) // a few huge images
	}
	type img struct {
		digest, repo, scanRef string
		finds                 []store.Finding
	}
	imgs := make([]*img, sp.Images)
	imgZipf := rand.NewZipf(r, 1.1, 8, zmax(len(cves)))
	for i := range imgs {
		d := fmt.Sprintf("sha256:%064x", 0xabcdef000000+i)
		repo := fmt.Sprintf("registry.example.org/team%d/app%03d", i%7, i)
		im := &img{digest: d, repo: repo, scanRef: repo + "@" + d}
		seen := make(map[int]bool, sizes[i])
		for tries := 0; len(im.finds) < sizes[i] && tries < sizes[i]*30; tries++ {
			var ci int
			if r.Float64() < 0.6 {
				ci = zi(imgZipf)
			} else {
				ci = r.Intn(len(cves))
			}
			if seen[ci] {
				continue
			}
			seen[ci] = true
			c := cves[ci]
			im.finds = append(im.finds, c.finding(c.pkgs[0], 0))
		}
		imgs[i] = im
		m.ImageFindings += len(im.finds)
		if len(im.finds) > m.BigImageFinds {
			m.BigImageFinds, m.BigImage, m.BigImageScan = len(im.finds), d, im.finds
		}
	}
	m.Images = len(imgs)

	// 4. Snapshot: packages, containers (popular images run on many hosts).
	imgPop := rand.NewZipf(r, 1.05, 2, zmax(len(imgs)))
	snaps := make([]store.HostSnapshot, 0, len(plans))
	upgOf := make([][]inventory.Upgradable, 0, len(plans)) // set after the proposal history: apt candidates change what a scan infers
	used := map[int]bool{}
	for i, hp := range plans {
		var ps []inventory.Package
		var ood []inventory.OutOfDistro // a few packages per host come from third-party sources (the /sources page)
		for _, p := range hp.pkgs {
			v := ver(p, hp.vers[p])
			if p >= 2000 && p%7 == 0 && len(ood) < 12 { // a dozen rare packages per host, as a vendor repository adds them
				ood = append(ood, inventory.OutOfDistro{Name: pkgName(p), Version: v, Origin: thirdPartyOrigin(p)})
			}
			ps = append(ps, inventory.Package{Name: pkgName(p), Version: v, Arch: "amd64", SourceName: srcName(p), SourceVersion: v})
		}
		m.Packages += len(ps)
		// apt offers the fixed version of every package that has a fixable CVE at an older build: the fix
		// plan of a proposal needs these candidates to count a package as installable
		var upg []inventory.Upgradable
		for _, p := range hp.pkgs {
			if v := hp.vers[p]; v < 2 {
				for _, c := range pkgCVEs[p] {
					if c.fixed {
						upg = append(upg, inventory.Upgradable{Name: pkgName(p), Current: ver(p, v), Candidate: ver(p, 2), OriginSuite: "stable-security"})
						break
					}
				}
			}
		}
		sn := store.HostSnapshot{Name: hp.name, ZabbixID: strconv.Itoa(1000 + i), IPs: []string{fmt.Sprintf("10.%d.%d.%d", i%4, i/250, i%250+1)},
			OS: inventory.OS{ID: "debian", Version: "12", Pretty: "Debian GNU/Linux 12"}, Packages: ps, PackagesAt: time.Now().Add(-time.Hour),
			Origin: &inventory.Origins{Known: true, Packages: ood}, TenantID: tenantOf(i)}
		upgOf = append(upgOf, upg)
		if r.Float64() < 0.7 {
			sn.ContainersKnown = true
			for j, nc := 0, 1+r.Intn(7); j < nc; j++ {
				k := zi(imgPop)
				if i*3+j < len(imgs) && j == 0 {
					k = i*3 + j // make sure every image runs somewhere
				}
				used[k] = true
				im := imgs[k]
				sn.Containers = append(sn.Containers, inventory.Container{Name: fmt.Sprintf("ctr-%d-%d", i, j), ImageRef: im.repo + ":latest",
					ImageDigest: im.digest, ScanRef: im.scanRef, State: "running", ComposeProject: fmt.Sprintf("proj%d", j%3)})
			}
			m.Containers += len(sn.Containers)
		}
		snaps = append(snaps, sn)
	}
	// images no container uses would be pruned by the real flow; attach them to the last host
	{
		last := &snaps[len(snaps)-1]
		last.ContainersKnown = true
		for k, im := range imgs {
			if !used[k] {
				last.Containers = append(last.Containers, inventory.Container{Name: fmt.Sprintf("extra-%d", k), ImageRef: im.repo + ":latest",
					ImageDigest: im.digest, ScanRef: im.scanRef, State: "running", ComposeProject: "extra"})
				m.Containers++
			}
		}
	}
	m.Snapshots = snaps
	t := time.Now()
	if err := st.ReplaceSnapshot(ctx, snaps); err != nil {
		return m, err
	}
	tm["ReplaceSnapshot (all hosts)"] = time.Since(t)
	logf("snapshot: %d packages, %d containers in %v", m.Packages, m.Containers, tm["ReplaceSnapshot (all hosts)"].Round(time.Millisecond))

	// 5. Findings per host through SaveScan, proposals through SyncProposals.
	var scanT, syncT time.Duration
	scanCPU0 := cpuTime()
	var seeded []hostPlanFindings
	for i, hp := range plans {
		var fs []store.Finding
		for _, p := range hp.pkgs {
			v := hp.vers[p]
			for _, c := range pkgCVEs[p] {
				if c.fixed && v == 2 {
					continue
				}
				fs = append(fs, c.finding(p, v))
			}
		}
		t = time.Now()
		if err := st.SaveScan(ctx, hp.name, "h"+hp.name, "db1", fs); err != nil {
			return m, err
		}
		scanT += time.Since(t)
		t = time.Now()
		if err := st.SyncProposals(ctx, hp.name, ""); err != nil {
			return m, err
		}
		syncT += time.Since(t)
		if sp.ProposalRounds > 0 {
			seeded = append(seeded, hostPlanFindings{name: hp.name, fs: fs})
		}
		m.HostFindings += len(fs)
		if len(fs) > 0 && i == len(plans)/2 {
			m.TypicalHostScan, m.TypicalHostPkgs = fs, len(hp.pkgs)
		}
		if len(fs) > m.BigHostFinds {
			m.BigHostFinds, m.BigHost, m.BigHostScan = len(fs), hp.name, fs
		}
	}
	tm["SaveScan (sum over hosts)"] = scanT
	tm["SaveScan CPU incl. SyncProposals"] = cpuTime() - scanCPU0
	tm["SyncProposals (sum over hosts)"] = syncT
	logf("host findings: %d (SaveScan %v, SyncProposals %v)", m.HostFindings, scanT.Round(time.Millisecond), syncT.Round(time.Millisecond))
	if _, err := SeedProposals(ctx, st, seeded, sp.ProposalRounds, sp.Seed, logf); err != nil {
		return m, err
	}
	if sp.ProposalRounds > 0 {
		for i := range snaps {
			snaps[i].Upgradable = upgOf[i]
		}
		if err := st.ReplaceSnapshot(ctx, snaps); err != nil {
			return m, err
		}
	}
	// The stored proposal ranks, which the server's background Refresher keeps in production.
	t = time.Now()
	if err := proprank.Ensure(ctx, st, nil, 0); err != nil {
		return m, err
	}
	tm["Proposal ranks (Ensure, all open)"] = time.Since(t)
	logf("proposal ranks: %v", tm["Proposal ranks (Ensure, all open)"].Round(time.Millisecond))

	var imgT time.Duration
	cpu0 := cpuTime()
	t = time.Now()
	ins := make([]store.ImageScanInput, 0, len(imgs))
	for _, im := range imgs {
		ins = append(ins, store.ImageScanInput{Digest: im.digest, Ref: im.scanRef, DBVersion: "db1", Findings: im.finds})
	}
	if err := st.SaveImageScans(ctx, ins); err != nil {
		return m, err
	}
	imgT += time.Since(t)
	tm["SaveImageScan (sum over images)"] = imgT
	tm["SaveImageScan CPU (user+sys of the process)"] = cpuTime() - cpu0
	logf("image findings: %d in %v (CPU %v)", m.ImageFindings, imgT.Round(time.Millisecond), tm["SaveImageScan CPU (user+sys of the process)"].Round(time.Millisecond))

	// 6. KEV (1%) and EPSS (40%, skewed low) for part of the CVEs.
	var kevs []store.KEVRow
	var epss []store.EPSSRow
	best, bestHits := "", -1
	for _, c := range cves {
		if r.Float64() < 0.01 {
			kevs = append(kevs, store.KEVRow{CVE: c.id, DateAdded: "2024-05-01", Ransomware: r.Float64() < 0.1})
		}
		if r.Float64() < 0.4 {
			s := math.Pow(r.Float64(), 4)
			epss = append(epss, store.EPSSRow{CVE: c.id, Score: s, Percentile: math.Sqrt(s)})
		}
		if c.hostHits > bestHits {
			best, bestHits = c.id, c.hostHits
		}
	}
	m.CommonCVE = best
	if err := st.ReplaceKEV(ctx, kevs, "2026-11-01"); err != nil {
		return m, err
	}
	if err := st.ReplaceEPSS(ctx, epss, "2026-11-01"); err != nil {
		return m, err
	}

	// 7. A few human assessments, so the joins have rows.
	if fs := m.BigHostScan; len(fs) >= 5 {
		for _, f := range fs[:5] {
			if _, err := st.AssessScoped(ctx, store.AllScope, "scale@x", store.AssessInput{Host: m.BigHost, VulnID: f.VulnID,
				State: store.AssessNotAffected, Justification: store.Justifications[0], Note: "not reachable"}); err != nil {
				return m, err
			}
		}
	}
	ps, err := st.ListProposals(ctx, 1000000)
	if err != nil {
		return m, err
	}
	m.Proposals = len(ps)
	m.Hosts = len(plans)
	tm["total build"] = time.Since(t0)
	return m, nil
}

// zmax is the largest value of a Zipf generator over n items; zi draws an index.
func zmax(n int) uint64 { return uint64(max(n, 1) - 1) }

func zi(z *rand.Zipf) int { return int(z.Uint64()) } // #nosec G115 -- bounded by zmax

// cpuTime is the user and system CPU time the process has used so far. It tells
// the time a write path needs from the time it waits for the disk (commits).
func cpuTime() time.Duration {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

// thirdPartyOrigin names the source of an out-of-distro package: a few vendor repositories and dpkg-status.
func thirdPartyOrigin(p int) string {
	k := p / 7 // p is a multiple of 7
	if k%15 == 14 {
		return store.OriginNoArchive
	}
	return fmt.Sprintf("vendor%d", k%14)
}
