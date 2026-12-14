package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"sync"
)

// Data for the MCP tool list_fix_actions: what can be fixed now, on which host.
//
// The set of findings is the "open, fix available" list of /vulns (ListCombinedPage
// with the page's own filter: assessed not_affected, parked and kernel-container
// groups are not in it), and the do-now units are the ones of the funnel at the top
// of /vulns, so the tool and the page cannot disagree. Everything else is read for
// all hosts of the list at once: no query per row.

// FixCandidatesQuery narrows FixCandidatesScoped.
type FixCandidatesQuery struct {
	// Host is one host name ("" = every host in scope).
	Host string
	// Hosts restricts to these hosts (nil = no restriction); Host and Hosts
	// together mean both.
	Hosts []string
	// Location is "" (both), LocHost or LocContainer.
	Location string
}

// IsPVEYes, IsPVENo and IsPVEUnknown are the values of FixHost.PVE.
const (
	IsPVEYes     = "yes"
	IsPVENo      = "no"
	IsPVEUnknown = "unknown"
)

// FixHost is what the tool reports about one host next to its actions.
type FixHost struct {
	Name                       string
	OSID, OSVersion, OSPretty  string // OSID is "debian", "ubuntu" or "" (a distribution PatchSight does not match)
	VirtContainer, VirtMachine string
	// MachineType is MachineTypeOf: lxc, vm, physical or unknown.
	MachineType    string
	RebootRequired *bool
	// PackagesAt is the Zabbix timestamp of the package list the findings are based
	// on, ReportedAt the newest Zabbix clock of the host's items (last report). Both are "" if unknown.
	PackagesAt, ReportedAt string
	// ScannedAt is the time of the last scan attempt; ScanOK is true when it succeeded
	// (the findings are current as of ScannedAt). "" and false: never scanned.
	ScannedAt string
	ScanOK    bool
	// PVE is IsPVEYes when pve-manager or proxmox-ve is installed, IsPVENo when the
	// package list is known and has neither, IsPVEUnknown when no package list is stored.
	PVE string
}

// FixContainer is one container as the inventory reports it.
type FixContainer struct {
	Host, Name, ImageRef, ImageDigest, ComposeProject, State string
	// ComposeWorkingDir and ComposeConfigFiles are untrusted host input (labels).
	ComposeWorkingDir, ComposeConfigFiles string
	// Stale: the host has not reported a container list for a while and this container is from the last
	// list (containers.stale_since). Its findings are real, but no action may be offered for it.
	Stale bool
}

// StillVulnerable is the last proposal of a host when it ended still_vulnerable:
// the (CVE, package) pairs that survived a fix. SyncProposals does not propose
// the same pairs again by itself.
type StillVulnerable struct {
	ProposalID int64
	UpdatedAt  string
	Pairs      map[[2]string]bool
}

// FixCandidates is the answer of FixCandidatesScoped.
type FixCandidates struct {
	// Findings are the open findings with a fix: host package groups and container
	// image findings (one row per container and finding), as /vulns lists them.
	Findings []ListedFinding
	// Images and Ctrs are set by FixCandidatesCompact instead of the container rows
	// of Findings: the findings of every image once, and per container the digest
	// it runs and how its findings differ from the digest's.
	Images map[string][]FixImgFinding
	Ctrs   []FixCtr
	// DoNow holds the funnel units "Package updates to install now" as (host,
	// ecosystem, unit) with unit the source package, or "kernel" for every kernel
	// build of the host.
	DoNow map[[3]string]bool
	// DoNowCtr holds the containers (host, name) of the image units of the funnel
	// ("Image updates to install now"): a container row of one of them is do_now.
	DoNowCtr map[[2]string]bool
	Hosts    map[string]*FixHost
	// Apts is what apt offers per host; Containers the container type per host (only
	// hosts that are containers).
	Apts           map[string]*HostApt
	ContainerTypes map[string]string
	Containers     map[[2]string]FixContainer // (host, container name)
	// PkgVersions is the installed version of the binary packages of the host
	// findings, (host, package).
	PkgVersions map[[2]string]string
	// Inferred is the worst FixInferred* level of the findings of a package, (host, package); a
	// package without an entry has a scanner fix (see inferfix.go).
	Inferred map[[2]string]int
	Still    map[string]StillVulnerable
	// LangLocs is the location of each language package of the host findings,
	// (host, ecosystem, name, installed version). See FixLangLoc.
	LangLocs map[[4]string]FixLangLoc
}

// FixLangLoc is where a language package was found on a host (table lang_packages).
type FixLangLoc struct {
	// Path is one example location (a program binary or a directory).
	Path string
	// Count is the number of locations of this version; above 1 there are more than Path.
	Count int
}

// FunnelUnitKey is the key of FixCandidates.DoNow for a host package: the unit
// is the source package name, or "kernel" for a kernel package of a deb host.
func FunnelUnitKey(host, eco, pkg, source string) [3]string {
	if eco == "" {
		eco = EcoDeb
	}
	if eco == EcoDeb && IsKernelPackage(pkg) {
		return [3]string{host, eco, "kernel"}
	}
	if source == "" {
		source = pkg
	}
	return [3]string{host, eco, source}
}

// goAll runs the functions concurrently and returns the first error.
type goAll struct {
	wg   sync.WaitGroup
	once sync.Once
	err  error
}

func (g *goAll) Go(f func() error) {
	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		if err := f(); err != nil {
			g.once.Do(func() { g.err = err })
		}
	}()
}

func (g *goAll) Wait() error {
	g.wg.Wait()
	return g.err
}

// FixCandidatesScoped reads everything list_fix_actions needs for the hosts in sc.
// The host findings, the container findings and the funnel units are read
// concurrently; each side reads the whole list in one pass (no per-block reads).
func (s *Store) FixCandidatesScoped(ctx context.Context, sc Scope, q FixCandidatesQuery) (FixCandidates, error) {
	return s.fixCandidates(ctx, sc, q, false)
}

// ErrFixTooLarge: the open findings of the request are far above the design target
// (see FixMaxHostFindings). Asking for one host (or one location) is smaller.
var ErrFixTooLarge = errors.New("too many open findings for one list")

// FixMaxHostFindings and FixMaxImageFindings are safety nets, far above the design
// target of 1.5M findings: the host findings are read for a few hosts at a time
// and never held together, the image findings are held as slim rows (about 100
// bytes each). A call that goes past them fails with ErrFixTooLarge.
//
// They are variables only so that a test can lower them.
var (
	FixMaxHostFindings  = 20_000_000
	FixMaxImageFindings = 5_000_000
)

// FixCandidatesCompact is FixCandidatesScoped with the container side in compact
// form: Findings holds the host findings only, and the container findings are in
// Images (once per digest) and Ctrs (see FixCtr). Memory then does not grow with
// the number of containers that run the same image.
func (s *Store) FixCandidatesCompact(ctx context.Context, sc Scope, q FixCandidatesQuery) (FixCandidates, error) {
	return s.fixCandidates(ctx, sc, q, true)
}

func (s *Store) fixCandidates(ctx context.Context, sc Scope, q FixCandidatesQuery, compact bool) (FixCandidates, error) {
	out := FixCandidates{DoNow: map[[3]string]bool{}, Hosts: map[string]*FixHost{}, Containers: map[[2]string]FixContainer{},
		PkgVersions: map[[2]string]string{}, Still: map[string]StillVulnerable{}, LangLocs: map[[4]string]FixLangLoc{}}
	var hostF, ctrF []ListedFinding
	var eg goAll
	if q.Location != LocContainer {
		eg.Go(func() (err error) {
			// the page's own filter: assessed, parked and kernel-container groups are not in it
			f := CombinedFilter{FindingFilter: FindingFilter{Host: q.Host, Hosts: q.Hosts}, Location: LocHost, Fix: FixAvailable, Park: true}
			var l CombinedList
			l, err = s.ListCombinedPage(ctx, sc, f, 0, AllRows)
			hostF = l.Findings
			return err
		})
		eg.Go(func() error {
			ff := CombinedFilter{FindingFilter: FindingFilter{Host: q.Host, Hosts: q.Hosts}, Park: true}
			ff.scope = sc
			ff.setPark(s)
			fn, err := s.funnelAll(ctx, sc, ff)
			if err != nil {
				return err
			}
			for _, u := range fn.units {
				out.DoNow[[3]string{u.Host, u.Ecosystem, u.Package}] = true
			}
			return nil
		})
	}
	if q.Location != LocHost {
		eg.Go(func() (err error) {
			ff := CombinedFilter{FindingFilter: FindingFilter{Host: q.Host, Hosts: q.Hosts}, Park: true}
			ff.scope = sc
			ff.setPark(s)
			out.DoNowCtr, err = s.funnelImageCtrs(ctx, sc, ff)
			return err
		})
		eg.Go(func() (err error) {
			if compact {
				out.Images, out.Ctrs, err = s.fixContainerCompact(ctx, sc, q.Host, q.Hosts)
				return err
			}
			ctrF, err = s.fixContainerFindings(ctx, sc, q.Host, q.Hosts)
			return err
		})
	}
	if err := eg.Wait(); err != nil {
		return out, err
	}
	out.Findings = append(hostF, ctrF...)
	return out, s.fixFill(ctx, sc, &out)
}

// fixFill reads the side tables of the hosts of out.Findings and out.Ctrs (host
// data, apt, container types, containers, installed versions, still_vulnerable).
func (s *Store) fixFill(ctx context.Context, sc Scope, out *FixCandidates) error {
	hostSet, ctrKeys := map[string]bool{}, map[[2]string]bool{}
	seenPair := map[[2]string]bool{}
	var pairs [][2]string // (host, binary package name) of the host findings
	var langs [][4]string // (host, ecosystem, name, version) of the language findings
	seenLang := map[[4]string]bool{}
	for _, c := range out.Ctrs {
		hostSet[c.Host] = true
		ctrKeys[[2]string{c.Host, c.Name}] = true
	}
	for _, l := range out.Findings {
		hostSet[l.Host] = true
		if l.Container != "" {
			ctrKeys[[2]string{l.Host, l.Container}] = true
			continue
		}
		if l.Ecosystem != "" && l.Ecosystem != EcoDeb {
			if k := [4]string{l.Host, l.Ecosystem, l.Pkg, l.Installed}; !seenLang[k] {
				seenLang[k] = true
				langs = append(langs, k)
			}
			continue
		}
		for _, b := range append(l.Binaries[:len(l.Binaries):len(l.Binaries)], l.Pkg) {
			if k := [2]string{l.Host, b}; !seenPair[k] {
				seenPair[k] = true
				pairs = append(pairs, k)
			}
		}
	}
	hosts := make([]string, 0, len(hostSet))
	for h := range hostSet {
		hosts = append(hosts, h)
	}
	if len(hosts) == 0 {
		return nil
	}
	hj := jsonNames(hosts)
	var mu sync.Mutex
	var eg2 goAll
	pkgVers := map[[2]string][]string{} // (host, package) -> installed versions (one per architecture)
	eg2.Go(func() error { return s.fixHosts(ctx, hj, out) })
	eg2.Go(func() (err error) {
		out.Apts, err = s.HostApts(ctx, hosts)
		return err
	})
	eg2.Go(func() (err error) {
		out.ContainerTypes, err = s.HostVirtContainers(ctx, hosts)
		return err
	})
	if len(ctrKeys) > 0 {
		eg2.Go(func() error {
			cs, err := queryAll(ctx, s.q(), `SELECT host,name,image_ref,image_digest,compose_project,state,compose_working_dir,compose_config_files,stale_since<>''
 FROM containers WHERE host IN (SELECT value FROM json_each(?1))`,
				func(r *sql.Rows, c *FixContainer) error {
					return r.Scan(&c.Host, &c.Name, &c.ImageRef, &c.ImageDigest, &c.ComposeProject, &c.State, &c.ComposeWorkingDir, &c.ComposeConfigFiles, &c.Stale)
				}, hj)
			if err != nil {
				return err
			}
			mu.Lock()
			defer mu.Unlock()
			for _, c := range cs {
				if ctrKeys[[2]string{c.Host, c.Name}] {
					out.Containers[[2]string{c.Host, c.Name}] = c
				}
			}
			return nil
		})
	}
	// the installed versions of the binary packages of the findings, read by index
	// lookup per (host, name); the chunks run concurrently
	const chunk = 20000
	for i := 0; i < len(pairs); i += chunk {
		part := pairs[i:min(i+chunk, len(pairs))]
		eg2.Go(func() error {
			pj, _ := json.Marshal(part)
			ps, err := queryAll(ctx, s.q(), `SELECT p.host,p.name,p.version FROM json_each(?1) j JOIN packages p ON p.host=j.value->>'$[0]' AND p.name=j.value->>'$[1]'`,
				func(r *sql.Rows, p *[3]string) error { return r.Scan(&p[0], &p[1], &p[2]) }, string(pj))
			if err != nil {
				return err
			}
			mu.Lock()
			defer mu.Unlock()
			for _, p := range ps {
				k := [2]string{p[0], p[1]}
				pkgVers[k] = append(pkgVers[k], p[2])
			}
			return nil
		})
	}
	// the example path and the location count of the language packages: one lookup per
	// chunk by index (name, ecosystem, version, host), never one per row
	for i := 0; i < len(langs); i += chunk {
		part := langs[i:min(i+chunk, len(langs))]
		eg2.Go(func() error {
			pj, _ := json.Marshal(part)
			type lrow struct {
				k [4]string
				l FixLangLoc
			}
			ls, err := queryAll(ctx, s.q(), `SELECT p.host,p.ecosystem,p.name,p.version,MIN(p.path),SUM(p.count) FROM json_each(?1) j
 JOIN lang_packages p ON p.name=j.value->>'$[2]' AND p.ecosystem=j.value->>'$[1]' AND p.version=j.value->>'$[3]' AND p.host=j.value->>'$[0]'
 GROUP BY p.host,p.ecosystem,p.name,p.version`,
				func(r *sql.Rows, v *lrow) error {
					return r.Scan(&v.k[0], &v.k[1], &v.k[2], &v.k[3], &v.l.Path, &v.l.Count)
				}, string(pj))
			if err != nil {
				return err
			}
			mu.Lock()
			defer mu.Unlock()
			if out.LangLocs == nil {
				out.LangLocs = make(map[[4]string]FixLangLoc, len(ls))
			}
			for _, v := range ls {
				out.LangLocs[v.k] = v.l
			}
			return nil
		})
	}
	eg2.Go(func() error {
		ir, err := queryAll(ctx, s.q(), `SELECT host,pkg,MAX(fix_inferred) FROM findings WHERE fix_inferred>0 AND host IN (SELECT value FROM json_each(?1)) GROUP BY host,pkg`,
			func(r *sql.Rows, v *struct {
				host, pkg string
				lvl       int
			}) error {
				return r.Scan(&v.host, &v.pkg, &v.lvl)
			}, hj)
		if err != nil {
			return err
		}
		mu.Lock()
		defer mu.Unlock()
		out.Inferred = make(map[[2]string]int, len(ir))
		for _, v := range ir {
			out.Inferred[[2]string{v.host, v.pkg}] = v.lvl
		}
		return nil
	})
	eg2.Go(func() error {
		st, err := s.fixStillOf(ctx, sc, hosts)
		mu.Lock()
		defer mu.Unlock()
		out.Still = st
		return err
	})
	if err := eg2.Wait(); err != nil {
		return err
	}
	// the highest version of each package by the version order of its host (dpkg's without host data)
	for k, vs := range pkgVers {
		cmp := CompareDebVersions
		if h := out.Hosts[k[0]]; h != nil {
			cmp = VersionOrderForOS(h.OSID)
		}
		best := vs[0]
		for _, v := range vs[1:] {
			if cmp(v, best) > 0 {
				best = v
			}
		}
		out.PkgVersions[k] = best
	}
	return nil
}

// fixContainerFindings lists the container pairs of the /vulns list "open, fix
// available" (host filter host, "" = all): the findings of an image are read once
// per digest and given to every container that runs it, except the pairs that are
// exceptions (assessed, lowered by maintainer VEX), which come in their real state.
// It returns what ListCombinedPage returns for the container side, in no order.
func (s *Store) fixContainerFindings(ctx context.Context, sc Scope, host string, hosts []string) ([]ListedFinding, error) {
	f := CombinedFilter{FindingFilter: FindingFilter{Host: host, Hosts: hosts}, Location: LocContainer, Fix: FixAvailable, Park: true}
	f.scope = sc
	f.setPark(s)
	curImg, err := s.currentImageAssessments(ctx, sc, host)
	if err != nil {
		return nil, err
	}
	acc := &combAcc{f: f, out: &CombinedList{Counts: map[string]TierCount{}}}
	cs, _, err := s.containerPrep(ctx, f, acc, curImg)
	if err != nil {
		return nil, err
	}
	if len(cs.edges) == 0 {
		return nil, nil
	}
	_, a9 := f.where(false)
	type irow struct {
		digest string
		id     int64
		f      Finding
	}
	args := cs.rowArgs(append(slices.Clone(a9), f.CVE, "", digestsOf(cs.edges)))
	rs, err := queryAll(ctx, s.q(), `SELECT i.digest,i.rowid,`+s.imageFindingCols()+` FROM image_findings i WHERE 1=1`+cs.rowSQL()+
		` AND i.digest IN (SELECT value FROM json_each(?12))`,
		func(r *sql.Rows, x *irow) error { return scanImageFinding(r, &x.f, &x.digest, &x.id) }, args...)
	if err != nil {
		return nil, err
	}
	byDigest := map[string][]*irow{}
	for i := range rs {
		byDigest[rs[i].digest] = append(byDigest[rs[i].digest], &rs[i])
	}
	hostsJ := map[string]bool{}
	for _, cts := range cs.edges {
		for _, c := range cts {
			hostsJ[c.host] = true
		}
	}
	hl := make([]string, 0, len(hostsJ))
	for h := range hostsJ {
		hl = append(hl, h)
	}
	type cinfo struct{ ref, project string }
	infos := map[[2]string]cinfo{}
	cr, err := queryAll(ctx, s.q(), `SELECT host,name,image_ref,compose_project FROM containers WHERE ref_ok=1 AND host IN (SELECT value FROM json_each(?1))`,
		func(r *sql.Rows, x *[4]string) error { return r.Scan(&x[0], &x[1], &x[2], &x[3]) }, jsonNames(hl))
	if err != nil {
		return nil, err
	}
	for _, c := range cr {
		infos[[2]string{c[0], c[1]}] = cinfo{c[2], c[3]}
	}
	// first seen: derived from the deployment history, as loadPairs does
	var sk []ctrSeenKey
	for d, cts := range cs.edges {
		for _, c := range cts {
			for _, x := range byDigest[d] {
				if !cs.excl[pairKey{c.host, c.name, x.id}] {
					sk = append(sk, ctrSeenKey{c.host, c.name, x.f.VulnID, x.f.Pkg})
				}
			}
		}
	}
	seen, err := s.containerFirstSeen(ctx, sk)
	if err != nil {
		return nil, err
	}
	var out []ListedFinding
	for d, cts := range cs.edges {
		for _, c := range cts {
			in := infos[[2]string{c.host, c.name}]
			for _, x := range byDigest[d] {
				if cs.excl[pairKey{c.host, c.name, x.id}] {
					continue
				}
				f := x.f
				if v, ok := seen[ctrSeenKey{c.host, c.name, f.VulnID, f.Pkg}]; ok {
					f.FirstSeen = seenString(v.At)
					f.SeenSinceStart = v.SinceStart
				}
				out = append(out, pairListed(f, c.host, c.name, c.repo, in.ref, in.project, curImg))
			}
		}
	}
	// the exceptions that pass the filters, in their real state
	if len(cs.x) > 0 {
		keys := make([]pairKey, len(cs.x))
		for i, r := range cs.x {
			keys[i] = pairKey{r.host, r.cont, r.ifid}
		}
		ps, err := s.loadPairs(ctx, keys, curImg)
		if err != nil {
			return nil, err
		}
		for i, k := range keys {
			// as hydrateRows: a row that is not the picked one is dropped
			if l := ps[k]; l != nil && l.VulnID == cs.x[i].vuln && l.Pkg == cs.x[i].pkg && l.Installed == cs.x[i].installed {
				out = append(out, *l)
			}
		}
	}
	return out, nil
}

// fixHosts fills out.Hosts for the hosts of the JSON array hj.
func (s *Store) fixHosts(ctx context.Context, hj string, out *FixCandidates) error {
	type row struct {
		h      FixHost
		reboot sql.NullBool
		ok     int
		pve    int
		pkgs   int
		clocks string
	}
	rs, err := queryAll(ctx, s.q(), `SELECT h.name,h.os_id,h.os_version,h.os_pretty,h.virt_container,h.virt_machine,h.reboot_required,h.packages_at,`+itemClocksSQL+`,
  COALESCE((SELECT scanned_at FROM scan_state WHERE host=h.name),''), COALESCE((SELECT ok FROM scan_state WHERE host=h.name),0),
  EXISTS(SELECT 1 FROM packages p WHERE p.host=h.name AND p.name IN ('pve-manager','proxmox-ve')),
  EXISTS(SELECT 1 FROM packages p WHERE p.host=h.name)
FROM hosts h WHERE h.name IN (SELECT value FROM json_each(?1))`,
		func(r *sql.Rows, x *row) error {
			return r.Scan(&x.h.Name, &x.h.OSID, &x.h.OSVersion, &x.h.OSPretty, &x.h.VirtContainer, &x.h.VirtMachine, &x.reboot, &x.h.PackagesAt, &x.clocks,
				&x.h.ScannedAt, &x.ok, &x.pve, &x.pkgs)
		}, hj)
	if err != nil {
		return err
	}
	for i := range rs {
		x := rs[i]
		h := x.h
		h.MachineType = MachineTypeOf(h.VirtContainer, h.VirtMachine)
		h.ReportedAt = reportedAt(h.PackagesAt, x.clocks)
		if x.reboot.Valid {
			h.RebootRequired = &x.reboot.Bool
		}
		h.ScanOK = x.ok == 1
		switch {
		case x.pve == 1:
			h.PVE = IsPVEYes
		case x.pkgs == 1:
			h.PVE = IsPVENo
		default:
			h.PVE = IsPVEUnknown
		}
		out.Hosts[h.Name] = &h
	}
	return nil
}

// fixStillOf returns the hosts whose newest proposal ended still_vulnerable.
func (s *Store) fixStillOf(ctx context.Context, sc Scope, hosts []string) (map[string]StillVulnerable, error) {
	out := map[string]StillVulnerable{}
	type row struct {
		id             int64
		host, upd, tgt string
	}
	rs, err := queryAll(ctx, s.q(), `SELECT p.id,p.host,p.updated_at,(SELECT targets FROM proposals WHERE id=p.id)
 FROM proposal_list p WHERE p.state=?1 AND p.host IN (SELECT value FROM json_each(?2)) AND `+hostScopeSQL("p.host", "?3")+`
 AND p.id=(SELECT MAX(q.id) FROM proposal_list q WHERE q.host=p.host)`,
		func(r *sql.Rows, x *row) error { return r.Scan(&x.id, &x.host, &x.upd, &x.tgt) }, StateStillVulnerable, jsonNames(hosts), sc.json())
	if err != nil {
		return out, err
	}
	for _, x := range rs {
		var ts []ProposalTarget
		if json.Unmarshal([]byte(x.tgt), &ts) != nil {
			continue
		}
		pairs := make(map[[2]string]bool, len(ts))
		for _, t := range ts {
			pairs[[2]string{t.VulnID, t.Pkg}] = true
		}
		out[x.host] = StillVulnerable{ProposalID: x.id, UpdatedAt: x.upd, Pairs: pairs}
	}
	return out, nil
}
