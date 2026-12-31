package store

import (
	"context"
	"database/sql"
	"strings"
)

// The funnel at the top of /vulns (docs/QUICKSTART.md): three levels that an admin
// can act on.
//
//	Level 1, Do now: distinct package updates (not findings, not CVEs) that fix
//	  an act-now issue (Immediate tier, CISA KEV, or EPSS at the floor) and exist.
//	Level 2, Matters: open findings of CRITICAL, HIGH or UNKNOWN severity, split
//	  into "fix exists" and "no fix yet".
//	Level 3, Background: the MEDIUM and LOW findings, the same split.
//
// Nothing is hidden: every finding is in level 2 or 3, and every level 1 update
// is listed. The counts follow the filters of the page for host, subnet and
// location only (a machine type filter is a host list plus a location).

// FunnelUpdate is one package update on one host that fixes act-now issues.
type FunnelUpdate struct {
	Host, Ecosystem string
	// Package is the source package name (the name of the package for a
	// language package); "kernel" stands for every installed kernel build of
	// the host (one new kernel and one reboot fix them all).
	Package string
	Kernel  bool
	// KernelFamily is the first word of the kernel package names of the unit
	// ("linux", "proxmox", "pve"); "" when the unit mixes several or is no kernel.
	KernelFamily       string
	Installed, FixedIn string
	// CVEs is the number of distinct act-now CVEs this update fixes.
	CVEs int
	// Worst is the worst severity among them.
	Worst string
}

// Search is the text for the search box that lists the findings of this update.
// For a kernel it is the family of the package names (a Proxmox kernel package
// holds no "linux"); a unit with several families gets no text, so that the
// list shows every fixable finding of the host and not a part of the update.
func (u FunnelUpdate) Search() string {
	if u.Kernel {
		return u.KernelFamily
	}
	return u.Package
}

// WorstRank is the order of Worst for a sort (0 is the most severe): the names
// do not sort by severity as text.
func (u FunnelUpdate) WorstRank() int { return rankOf(severityRank, u.Worst) }

// kernelFamilyOf is the first word of a kernel package name (up to the first "-").
func kernelFamilyOf(pkg string) string {
	fam, _, _ := strings.Cut(pkg, "-")
	return fam
}

// FunnelSev is a pair of finding counts.
type FunnelSev struct{ Fixable, NoFix int }

// Total is both counts added.
func (s FunnelSev) Total() int { return s.Fixable + s.NoFix }

// Funnel is the data of the three levels.
type Funnel struct {
	// Ok is true when the funnel was computed (it is not for a search text with line breaks).
	Ok bool
	// Updates lists the package updates of level 1 (the most urgent first, at
	// most FunnelListMax); UpdateCount is the exact number.
	Updates     []FunnelUpdate
	UpdateCount int
	// UpdateCVEs is the sum of the CVEs of all updates (a CVE that two updates fix counts twice); ImageCVEs the same for images.
	UpdateCVEs, ImageCVEs int
	UpdateHosts           int
	// Truncated is true when Updates holds fewer rows than UpdateCount.
	Truncated bool
	// Images lists the image units of level 1 (the most urgent first, at most
	// FunnelImageListMax): one per image digest whose findings a new image fixes (funnel_images.go).
	// ImageCount, ImageContainers and ImageHosts are exact. ImagesTruncated is true when
	// Images holds fewer rows than ImageCount.
	Images                                  []FunnelImage
	ImageCount, ImageContainers, ImageHosts int
	ImagesTruncated                         bool
	// Cleanup counts the act-now units that need no update: an old kernel that is
	// not booted, an orphaned package, a fixed kernel that waits for a reboot.
	Cleanup int
	// RebootCVEs and RebootHosts count the act-now CVEs whose fix is installed but not
	// active (a kernel waits for a reboot) and the hosts that must reboot.
	RebootCVEs, RebootHosts int
	// units is every level 1 update, not cut at FunnelListMax (FixCandidatesScoped).
	units []FunnelUpdate
	// Sev holds the findings by severity name (CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN).
	Sev map[string]FunnelSev
}

// FunnelListMax bounds the rows of the level 1 list.
const FunnelListMax = 500

// FunnelImageListMax bounds the rows of the image update list (each row lists its containers, so it is
// shorter than the package list). The counts above it are exact; a host filter shows the others.
const FunnelImageListMax = 100

// Matters is level 2: CRITICAL, HIGH and UNKNOWN severity.
func (f Funnel) Matters() FunnelSev { return f.sum("CRITICAL", "HIGH", "UNKNOWN") }

// Background is level 3: MEDIUM and LOW.
func (f Funnel) Background() FunnelSev { return f.sum("MEDIUM", "LOW") }

func (f Funnel) sum(names ...string) FunnelSev {
	var t FunnelSev
	for _, n := range names {
		t.Fixable += f.Sev[n].Fixable
		t.NoFix += f.Sev[n].NoFix
	}
	return t
}

// kernelFamilySQL is IsKernelPackage on the column col as a SQL condition (a
// test keeps the two equal).
func kernelFamilySQL(col string) string {
	var parts []string
	for _, p := range []string{"linux-image", "linux-image-unsigned", "linux-headers", "linux-modules", "linux-modules-extra",
		"linux-modules-iwlwifi", "linux-tools", "linux-cloud-tools", "linux-buildinfo", "linux-source",
		"proxmox-kernel", "proxmox-headers", "pve-kernel", "pve-headers"} {
		parts = append(parts, col+` GLOB '`+p+`-[0-9]*'`)
	}
	return `(` + strings.Join(parts, ` OR `) + `)`
}

// funnelFilter is the part of f that the funnel obeys: the host, the subnet, the
// location and the scope. Every other filter narrows the list below, not the
// funnel. The location is kept because the machine type filter of /vulns sets it
// together with the host list: a funnel that kept one and dropped the other
// would count findings that no list of that filter shows.
func funnelFilter(f CombinedFilter) CombinedFilter {
	return CombinedFilter{FindingFilter: FindingFilter{Host: f.Host, Hosts: f.Hosts, scope: f.scope},
		Location: f.Location, Park: f.Park, parkCutoff: f.parkCutoff}
}

// funnelReusesExc reports whether the exception rows computed for f are also the
// ones of the funnel filter (no flag filter and no search changes them; the
// location is the same in both, so both hold the rows of the same sides).
func funnelReusesExc(f CombinedFilter) bool {
	return f.Severity == "" && f.Vector == "" && f.Impact == "" && !f.RemoteUnauth && f.Query == "" && !f.HideUnknown &&
		f.Kernel == "" && f.Orphan == "" && f.ThirdParty == "" && f.CVE == ""
}

// funnel computes the Funnel for the filter f (scope set). exc are the exception
// rows of listCombinedPage for funnelFilter(f), or nil to read them here.
func (s *Store) funnel(ctx context.Context, sc Scope, f CombinedFilter, exc []excRow, haveExc bool, pg FunnelPages) (Funnel, error) {
	return s.funnelWith(ctx, sc, f, exc, haveExc, false, pg)
}

// FunnelPage asks for one sorted page of a level 1 list (docs/SCALE.md, section 34). Limit 0 = the default list (the
// most urgent first, cut at FunnelListMax or FunnelImageListMax). The sort keys of the update list are "host",
// "package", "installed", "fixed", "cves" and "worst"; of the image list "image", "containers", "cves", "findings" and
// "worst"; any other key (and "urgent") is the urgency order. Rows of an equal key keep the urgency order, also when Desc.
type FunnelPage struct {
	Sort          string
	Desc          bool
	Offset, Limit int
	// NoList: the caller does not show this list. A request that the stored header (header_store.go) can answer
	// leaves the list out; any other request makes it as before.
	NoList bool
}

// FunnelPages are the pages of the two lists of level 1.
type FunnelPages struct{ Updates, Images FunnelPage }

// funnelAll is funnel with every level 1 unit in Funnel.units (not cut at FunnelListMax).
func (s *Store) funnelAll(ctx context.Context, sc Scope, f CombinedFilter) (Funnel, error) {
	return s.funnelWith(ctx, sc, f, nil, false, true, FunnelPages{})
}

func (s *Store) funnelWith(ctx context.Context, sc Scope, f CombinedFilter, exc []excRow, haveExc, all bool, pg FunnelPages) (Funnel, error) {
	ff := funnelFilter(f)
	if !haveExc {
		var err error
		if _, exc, _, err = s.listCombinedPage(ctx, sc, ff, 0, 0); err != nil {
			return Funnel{}, err
		}
	}
	out := Funnel{Ok: true, Sev: map[string]FunnelSev{}}
	act, err := s.actCVEs(ctx)
	if err != nil {
		return out, err
	}
	if err := s.funnelUpdates(ctx, ff, exc, act, &out, all, pg.Updates); err != nil {
		return out, err
	}
	if err := s.fillFunnelImages(ctx, ff, exc, act, &out, pg.Images); err != nil {
		return out, err
	}
	if err := s.funnelSeverities(ctx, ff, exc, &out); err != nil {
		return out, err
	}
	return out, nil
}

// fillFunnelImages adds the image units to level 1.
func (s *Store) fillFunnelImages(ctx context.Context, f CombinedFilter, exc []excRow, act map[string]bool, out *Funnel, pg FunnelPage) error {
	list, t, err := s.funnelImages(ctx, f, exc, act, FunnelImageListMax, pg)
	if err != nil {
		return err
	}
	out.ImageCount, out.ImageContainers, out.ImageHosts = t.Units, t.Containers, t.Hosts
	out.ImagesTruncated = t.Units > len(list) && pg.Limit == 0
	out.ImageCVEs = t.CVEs
	out.Images = list
	return nil
}

// ActionCount is the number of actions of level 1: package updates and image updates.
func (f Funnel) ActionCount() int { return f.UpdateCount + f.ImageCount }

// funnelUnits is the list of level 1 (every update unit, not cut) of the funnel
// for f, without the levels 2 and 3 that the caller does not need. It equals
// funnel(...).units.
func (s *Store) funnelUnits(ctx context.Context, sc Scope, f CombinedFilter) ([]FunnelUpdate, error) {
	ff := funnelFilter(f)
	var exc []excRow
	var act map[string]bool
	var eg goAll
	eg.Go(func() (err error) {
		_, exc, _, err = s.listCombinedPage(ctx, sc, ff, 0, 0)
		return err
	})
	eg.Go(func() (err error) {
		act, err = s.actCVEs(ctx)
		return err
	})
	if err := eg.Wait(); err != nil {
		return nil, err
	}
	out := Funnel{Ok: true, Sev: map[string]FunnelSev{}}
	if err := s.funnelUpdates(ctx, ff, exc, act, &out, true, FunnelPage{}); err != nil {
		return nil, err
	}
	return out.units, nil
}

type unitKey struct{ host, eco, pkg, ver string }

type unitAcc struct {
	kernel          bool
	cves            map[string]int // vuln id -> best (lowest) severity rank
	installed, fixd map[string]bool
	fams            map[string]bool // kernel units: the families of the package names
}

// family is the one kernel family of the unit, or "" when there are several.
func (u *unitAcc) family() string {
	if len(u.fams) != 1 {
		return ""
	}
	for f := range u.fams {
		return f
	}
	return ""
}

// update is the level 1 row of the unit under key k.
func (u *unitAcc) update(k unitKey, cmp VersionOrder) FunnelUpdate {
	worst := 4
	for _, r := range u.cves {
		worst = min(worst, r)
	}
	return FunnelUpdate{Host: k.host, Ecosystem: k.eco, Package: k.pkg, Kernel: u.kernel, KernelFamily: u.family(),
		Installed: pickVersion(u.installed, -1, cmp), FixedIn: pickVersion(u.fixd, 1, cmp), CVEs: len(u.cves), Worst: severityOf(worst)}
}

func versionList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
}

func (u *unitAcc) add(vuln string, sev int, installed, fixed string, fams ...string) {
	if u.cves == nil {
		u.cves = map[string]int{}
		u.installed, u.fixd, u.fams = map[string]bool{}, map[string]bool{}, map[string]bool{}
	}
	for _, f := range fams {
		if f != "" {
			u.fams[f] = true
		}
	}
	if old, ok := u.cves[vuln]; !ok || sev < old {
		u.cves[vuln] = sev
	}
	for _, v := range versionList(installed) {
		u.installed[v] = true
	}
	for _, v := range versionList(fixed) {
		u.fixd[v] = true
	}
}

// funnelUpdatesSQL is the query of level 1. ?1 host, ?2 hosts, ?3 scope, ?4 the
// keys of the exception groups, ?5 the EPSS floor.
func funnelUpdatesSQL() string {
	unitPkg := `CASE WHEN ` + kernelFamilySQL("g.pkg") + ` THEN 'kernel' ELSE g.gs END`
	unitVer := `CASE WHEN ` + kernelFamilySQL("g.pkg") + ` THEN '' ELSE g.gv END`
	common := ` g.hasfix=1 AND (?1='' OR g.host=?1) AND (?2='' OR g.host IN (SELECT value FROM json_each(?2))) AND ` + hostScopeSQL("g.host", "?3") +
		` AND g.host||char(31)||g.vuln_id||char(31)||g.gs||char(31)||g.gv NOT IN (SELECT value FROM json_each(?4))`
	fam := `CASE WHEN ` + kernelFamilySQL("g.pkg") + ` THEN substr(g.pkg, 1, instr(g.pkg, '-') - 1) ELSE '' END`
	cols := `g.host h, g.ecosystem e, ` + unitPkg + ` p, ` + unitVer + ` v, g.vuln_id c, g.sevrank r, g.fixed_version f, g.installed i, ` + kernelFamilySQL("g.pkg") + ` k, ` + fam + ` m`
	return `WITH act(cve) AS MATERIALIZED (SELECT cve FROM kev UNION SELECT cve FROM epss WHERE score>0 AND score>=?5),
u AS (
 SELECT ` + cols + ` FROM finding_groups g INDEXED BY finding_groups_fix_tier WHERE g.tier_rank=0 AND` + common + `
 UNION ALL
 SELECT ` + cols + ` FROM act CROSS JOIN finding_groups g INDEXED BY finding_groups_fix_vuln ON g.vuln_id=act.cve WHERE g.tier_rank<>0 AND` + common + `)
SELECT h,e,p,v,c,MIN(r),group_concat(DISTINCT f),group_concat(DISTINCT i),MAX(k),group_concat(DISTINCT m) FROM u GROUP BY h,e,p,v,c`
}

// funnelUpdates fills level 1 from the stored units (funnel_units.go). The units that hold an
// exception group (assessed, kernel, orphaned, third-party) are judged here by their real state.
// all keeps every unit in out.units (FixCandidatesScoped); else only the list of the page is read.
func (s *Store) funnelUpdates(ctx context.Context, f CombinedFilter, exc []excRow, act map[string]bool, out *Funnel, all bool, pg FunnelPage) error {
	if f.Location == LocContainer {
		return nil // image findings need a new image, not a package update
	}
	if s.funnelStale() { // the table is being built: the same answer from the groups
		if err := s.funnelUpdatesLive(ctx, f, exc, act, out); err != nil {
			return err
		}
		if pg.Limit > 0 {
			out.Updates, out.Truncated = pageUpdates(out.units, pg), false
		}
		if !all {
			out.units = nil
		}
		return nil
	}
	limit := FunnelListMax + 1
	if all || pg.Limit > 0 {
		limit = 0
	}
	list, err := s.readFunnelUnits(ctx, f, exc, act, limit, pg, out)
	if err != nil {
		return err
	}
	if pg.Limit > 0 { // the page itself
		out.Updates, out.Truncated = list, false
		return nil
	}
	if all {
		out.units = list
	}
	if len(list) > FunnelListMax {
		list = list[:FunnelListMax]
	}
	out.Truncated = out.UpdateCount > len(list)
	out.Updates = list
	return nil
}

// pickVersion returns the highest (dir 1) or lowest (dir -1) of the versions by
// the version order of the host (dpkg order when cmp is nil); several of them need a
// decision only for a kernel unit.
func pickVersion(set map[string]bool, dir int, cmp VersionOrder) string {
	if cmp == nil {
		cmp = CompareDebVersions
	}
	best := ""
	for v := range set {
		if best == "" || cmp(v, best)*dir > 0 {
			best = v
		}
	}
	return best
}

// funnelSeverities fills levels 2 and 3: every finding of the filter by severity
// and by whether a fix exists, from the count tables corrected by the exception rows.
func (s *Store) funnelSeverities(ctx context.Context, f CombinedFilter, exc []excRow, out *Funnel) error {
	add := func(sev string, hasFix bool, n int) {
		c := out.Sev[sev]
		if hasFix {
			c.Fixable += n
		} else {
			c.NoFix += n
		}
		out.Sev[sev] = c
	}
	_, a9 := f.where(false)
	type row struct {
		sev string
		hf  int
		n   int
	}
	// A funnel of the whole scope (no host, no subnet) reads the severity counts from the
	// rollup of the scope: a few rows, whatever the number of hosts and images.
	if f.Host == "" && f.Hosts == nil && !f.scope.Empty() && f.scope.host == "" {
		for loc := 0; loc <= 1; loc++ {
			if (loc == 0 && f.Location == LocContainer) || (loc == 1 && f.Location == LocHost) {
				continue
			}
			rs, err := queryAll(ctx, s.q(), `SELECT c.severity,c.hasfix,SUM(c.n) FROM count_rollup c WHERE c.sc IN (SELECT value FROM json_each(?1)) AND c.loc=?2 GROUP BY 1,2`,
				func(r *sql.Rows, x *row) error { return r.Scan(&x.sev, &x.hf, &x.n) }, rollupScopesJSON(f.scope), loc)
			if err != nil {
				return err
			}
			for _, r := range rs {
				add(r.sev, r.hf == 1, r.n)
			}
		}
		for i := range exc {
			e := &exc[i]
			add(severityOf(e.sev), e.hasFix, -1)
			if e.kept {
				add(severityOf(e.sev), e.hasFix, 1)
			}
		}
		return nil
	}
	if f.Location != LocContainer {
		rs, err := queryAll(ctx, s.q(), `SELECT c.severity,c.hasfix,SUM(c.n) FROM finding_group_counts c WHERE `+countFilterSQL()+` GROUP BY 1,2`,
			func(r *sql.Rows, x *row) error { return r.Scan(&x.sev, &x.hf, &x.n) }, a9...)
		if err != nil {
			return err
		}
		for _, r := range rs {
			add(r.sev, r.hf == 1, r.n)
		}
	}
	var edges map[string][]ctrRef
	if f.Location != LocHost {
		var err error
		if edges, err = s.scopedEdges(ctx, f, nil); err != nil {
			return err
		}
	}
	if len(edges) > 0 {
		cs, err := queryAll(ctx, s.q(), `SELECT d.digest,d.severity,d.hasfix,SUM(d.n) FROM digest_counts d WHERE d.digest IN (SELECT value FROM json_each(?1)) GROUP BY 1,2,3`,
			func(r *sql.Rows, x *struct {
				d, sev string
				hf, n  int
			}) error {
				return r.Scan(&x.d, &x.sev, &x.hf, &x.n)
			}, digestsOf(edges))
		if err != nil {
			return err
		}
		for _, c := range cs {
			add(c.sev, c.hf == 1, c.n*len(edges[c.d]))
		}
	}
	for i := range exc {
		e := &exc[i]
		add(severityOf(e.sev), e.hasFix, -1)
		if e.kept {
			add(severityOf(e.sev), e.hasFix, 1)
		}
	}
	return nil
}
