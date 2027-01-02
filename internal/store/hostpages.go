package store

// Queries of the host sub-pages (/hosts/{name}/vulns, /software and the tab
// counts of the host header). Both lists are one SQL statement over the rows
// of ONE host (every table is read through its host index), filtered, sorted
// and cut to the page in SQL: a host with thousands of packages or findings
// never loads a full list into Go. The tenant check is the caller's host
// guard plus hostVisible here.

import (
	"context"
	"database/sql"
	"encoding/json"
	"patchsight/internal/images"
	"patchsight/internal/inventory"
	"slices"
	"strings"
	"time"

	"modernc.org/sqlite"
)

// debver is a SQLite collation that orders version strings like dpkg does
// (CompareDebVersions: epochs, "~", digit runs as numbers), so the version columns of
// the host tables sort "1.10" after "1.9". It is registered once for every connection
// of the driver. Versions of other ecosystems (pip, npm, composer) use the same rule,
// which orders ordinary dotted numbers correctly.
func init() {
	sqlite.MustRegisterCollationUtf8("debver", func(a, b string) int { return CompareDebVersions(a, b) })
}

// Source kinds of a host finding (HostFinding.Source) and of a software row.
const (
	SrcOS        = "os"
	SrcLang      = "lang"
	SrcPHP       = "php"
	SrcContainer = "container"
)

// Status filter values of HostFindFilter.
const (
	HostStatusOpen     = "" // not assessed
	HostStatusAI       = "ai"
	HostStatusReboot   = "reboot" // fixed build installed, only the reboot is missing
	HostStatusParked   = "parked" // no fix for more than the configured days (park.go)
	HostStatusAssessed = "assessed"
	HostStatusAll      = "all"
)

// HostFindFilter filters and orders the findings of one host.
type HostFindFilter struct {
	Severity string // "" or CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN
	// Source: "" (all), SrcOS, SrcLang, SrcPHP, SrcContainer or "container:<name>".
	Source string
	Fix    string // "", FixAvailable or FixNone
	Status string // HostStatus*
	// Package is an exact package name (the link of a software row); Query a
	// substring of the CVE id, package or title.
	Package, Query string
	// Sort is one of the HostFindSort* keys ("" = priority); Desc reverses it.
	Sort string
	Desc bool
	// AIVulns are the CVE ids with an AI hint on this host; Inactive are the
	// group keys (see InactiveKernels) of kernel builds that are not booted.
	AIVulns  []string
	Inactive map[[2]string]bool
}

// Sort keys of HostFindFilter.
const (
	HostFindSortID       = "id"
	HostFindSortSeverity = "severity"
	HostFindSortPriority = "priority"
	HostFindSortSource   = "source"
	HostFindSortPackage  = "package"
	HostFindSortInstall  = "installed"
	HostFindSortFixed    = "fixed"
	HostFindSortStatus   = "status"
	HostFindSortFirst    = "first"
)

// HostFinding is one row of the findings table of a host: a host package group
// (one CVE and source build), a language package, a PHP application or one
// finding of one container.
type HostFinding struct {
	Source    string // SrcOS | SrcLang | SrcPHP | SrcContainer
	Container string // container name, "" for the others
	Image     string // image repository an assessment of a container finding is keyed by
	Eco       string // ecosystem of a host finding
	VulnID    string
	Pkg       string
	Installed string
	Fixed     string // "" = no fix
	Severity  string
	Title     string
	FirstSeen string // "" for a container finding
	Tier      string // now | soon | plan
	Assessed  bool   // current not_affected assessment
	AIHint    bool
	// KernelInactive: an installed kernel build that is not booted (tier plan).
	KernelInactive bool
	Path           string
	// Vex is the maintainer's VEX statement of a container finding (nil = none).
	Vex *MaintainerVex
	// Waiting: the fixed version of a container finding that waits for upstream (Fixed is "").
	Waiting string
	// RebootPending: a kernel finding whose fix is installed; only the reboot is missing.
	RebootPending bool
	// SeenSinceStart: FirstSeen of a container finding is only the start of recording.
	SeenSinceStart bool
}

// HostFindPage is one page of the findings of a host.
type HostFindPage struct {
	Rows  []HostFinding
	Total int
}

// SourceCount is a source (or one container) with its number of open findings.
type SourceCount struct {
	Source    string // SrcOS ... or "container:<name>" for one container
	Container string
	Open      int
}

// HostFindSummary counts the findings of a host (no filter).
type HostFindSummary struct {
	Open, Assessed, AIHints int
	// Parked counts the findings that are parked (no fix for a long time; they
	// are not in Open, Sev or the tiers, but they are in FixNone).
	Parked, ParkedCritical int
	// Reboot counts the open findings that only wait for a reboot (a kernel fix is installed).
	Reboot int
	// Sev counts the open findings by severity rank (0 CRITICAL .. 4 UNKNOWN).
	Sev               [5]int
	FixAvail, FixNone int
	// ContainerOpen and ContainerFix count the open findings of the host's container images
	// (all and with a fixed version): they are part of Open and FixAvail, and no package update
	// of the host fixes them (the image needs a new version).
	ContainerOpen, ContainerFix int
	Sources                     []SourceCount
	Now, Soon, PlanOnly, Watch  int // open findings by tier
}

// hostFindCTE is the union of the finding rows of one host. ?1 host, ?2 now,
// ?3 JSON array of CVE ids with an AI hint, ?4 JSON array of the inactive
// kernel keys (source name, char 31, source version), ?5 the github-repo
// ecosystem (PHP application advisories), ?6 the parking cutoff ("" = off), ?7 the JSON array of the reboot-pending groups.
func (s *Store) hostFindCTE() string {
	// ct: the scanned containers of the host with the repository of each, computed once per container
	// (it was computed four times for every finding row: 0.1 s for 40,000 image findings).
	return `WITH cur AS MATERIALIZED (
 SELECT a.image AS im, a.vuln_id AS v FROM assessments a WHERE a.host=?1 AND a.state='not_affected' AND a.expires_at>?2
  AND a.id=(SELECT MAX(x.id) FROM assessments x WHERE x.host=a.host AND x.image=a.image AND x.vuln_id=a.vuln_id)
), ct AS MATERIALIZED (
 SELECT c.name AS name, c.image_digest AS dg, ` + containerRepoSQL("c") + ` AS repo FROM containers c
 JOIN image_scans sc ON sc.digest=c.image_digest AND sc.ok=1 WHERE c.host=?1 AND c.ref_ok=1
), f AS (
 SELECT CASE WHEN g.ecosystem IN ('os','nvd-cpe') THEN 'os' WHEN g.ecosystem=?5 THEN 'php' ELSE 'lang' END AS src, '' AS cont, '' AS repo, g.ecosystem AS eco,
  g.vuln_id AS vuln, g.pkg AS pkg, g.installed AS installed, g.fixed_version AS fixed, g.severity AS severity, g.sevrank AS sevrank,
  CASE WHEN g.ecosystem='os' AND g.gs||char(31)||g.gv IN (SELECT value FROM json_each(?4)) THEN 2 ELSE g.tier_rank END AS tier,
  g.hasfix AS hasfix, g.first_seen AS seen, g.title AS title, g.path AS path, g.binaries AS bins,
  (g.hasfix=0 AND ?6<>'' AND g.first_seen<>'' AND g.first_seen<?6) AS parked,
  EXISTS(SELECT 1 FROM cur WHERE im='' AND v=g.vuln_id) AS assessed,
  g.vuln_id IN (SELECT value FROM json_each(?3)) AS ai,
  (g.ecosystem='os' AND g.gs||char(31)||g.gv IN (SELECT value FROM json_each(?4))) AS kin,
  (g.ecosystem='os' AND g.vuln_id||char(31)||g.gs||char(31)||g.gv IN (SELECT value FROM json_each(?7))) AS rbt,
  '' AS vexs, '' AS vext, '' AS vexsrc, '' AS vexu, 0 AS vexlow, '' AS waiting
 FROM finding_groups g WHERE g.host=?1
 UNION ALL
 SELECT 'container', ct.name, ct.repo, '', i.vuln_id, i.pkg, i.installed, i.fixed_version, i.severity, i.sevrank,
  CASE WHEN ` + s.vexLoweredSQL("i.") + ` THEN 2 ELSE i.tier_rank END, i.hasfix, '', i.title, '', '', 0,
  ct.repo<>'' AND EXISTS(SELECT 1 FROM cur WHERE im=ct.repo AND v=i.vuln_id), 0, 0, 0,
  i.vex_status, i.vex_statement, i.vex_source, i.vex_url, ` + s.vexLoweredSQL("i.") + `, i.waiting_fix
 FROM ct JOIN image_findings i ON i.digest=ct.dg
)`
}

func jsonStrings(v []string) string {
	if v == nil {
		v = []string{}
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// hostRebootPending returns the groups of the host that only wait for a reboot: a
// kernel build that is older than a newer installed build of the same flavour, with a
// fix that this newer build already carries (the rule of /vulns?kernel=reboot, see
// RebootPendingBuilds and RebootPending). The keys are vuln, source name and source
// version joined by char 31. Nil when the host reports no pending reboot.
func (s *Store) hostRebootPending(ctx context.Context, host string) ([]string, error) {
	_, pending, _, err := s.kernelStates(ctx, host)
	if err != nil || len(pending) == 0 {
		return nil, err
	}
	names := map[string]bool{}
	for k := range pending {
		names[k[0]] = true
	}
	var nl []string
	for n := range names {
		nl = append(nl, n)
	}
	slices.Sort(nl)
	type grp struct{ vuln, gs, gv, fixed, bins string }
	gs, err := queryAll(ctx, s.q(), `SELECT vuln_id, gs, gv, fixed_version, binaries FROM finding_groups WHERE host=?1 AND ecosystem='os' AND gs IN (SELECT value FROM json_each(?2))`,
		func(r *sql.Rows, g *grp) error { return r.Scan(&g.vuln, &g.gs, &g.gv, &g.fixed, &g.bins) }, host, jsonStrings(nl))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, g := range gs {
		newest, ok := pending[[2]string{g.gs, g.gv}]
		if !ok {
			continue
		}
		bins := strings.Split(g.bins, "\n")
		if RebootPending(g.fixed, newest) && allBinaries(bins, IsContainerNoEffectPackage) {
			out = append(out, g.vuln+"\x1f"+g.gs+"\x1f"+g.gv)
		}
	}
	slices.Sort(out)
	return out, nil
}

func (s *Store) hostFindBase(ctx context.Context, host string, aiVulns []string, inactive map[[2]string]bool) ([]any, error) {
	rb, err := s.hostRebootPending(ctx, host)
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(inactive))
	for k, ok := range inactive {
		if ok {
			keys = append(keys, k[0]+"\x1f"+k[1])
		}
	}
	slices.Sort(keys)
	return []any{host, s.nowStr(), jsonStrings(aiVulns), jsonStrings(keys), EcoGitHubRepo, s.parkCutoff(), jsonStrings(rb)}, nil
}

// where builds the filter on f (parameters from ?6 on).
func (f HostFindFilter) where(args []any) (string, []any) {
	var c []string
	add := func(cond string, v ...any) {
		c = append(c, cond)
		args = append(args, v...)
	}
	n := func() string { return "?" + itoa(len(args)+1) }
	switch f.Status {
	case HostStatusAI:
		c = append(c, `assessed=0 AND ai=1`)
	case HostStatusReboot:
		c = append(c, `assessed=0 AND rbt=1`)
	case HostStatusParked:
		c = append(c, `assessed=0 AND parked=1`)
	case HostStatusAssessed:
		c = append(c, `assessed=1`)
	case HostStatusAll:
	default:
		// like /vulns: the default view leaves the parked findings out, "no fix yet" lists them
		if f.Fix == FixNone {
			c = append(c, `assessed=0`)
		} else {
			c = append(c, `assessed=0 AND parked=0`)
		}
	}
	if f.Severity != "" {
		add(`severity=`+n(), f.Severity)
	}
	switch {
	case f.Source == SrcContainer:
		c = append(c, `src='container'`)
	case strings.HasPrefix(f.Source, "container:"):
		add(`src='container' AND cont=`+n(), strings.TrimPrefix(f.Source, "container:"))
	case f.Source != "":
		add(`src=`+n(), f.Source)
	}
	switch f.Fix {
	case FixAvailable:
		c = append(c, `hasfix=1`)
	case FixNone:
		c = append(c, `hasfix=0`)
	}
	if f.Package != "" {
		add(`pkg=`+n(), f.Package)
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		if r := []rune(q); len(r) > maxQueryRunes {
			q = string(r[:maxQueryRunes])
		}
		like := "%" + likeEscape(q) + "%"
		i := n()
		args = append(args, like)
		c = append(c, `(vuln LIKE `+i+` ESCAPE '\' COLLATE NOCASE OR pkg LIKE `+i+` ESCAPE '\' COLLATE NOCASE OR title LIKE `+i+` ESCAPE '\' COLLATE NOCASE OR bins LIKE `+i+` ESCAPE '\' COLLATE NOCASE)`)
	}
	if len(c) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(c, " AND "), args
}

// order is the ORDER BY of the filter: the chosen key, then the urgency order.
func (f HostFindFilter) order() string {
	key := map[string]string{
		HostFindSortID: `vuln`, HostFindSortSeverity: `sevrank`, HostFindSortPriority: `tier`,
		HostFindSortSource: `src||cont`, HostFindSortPackage: `pkg COLLATE NOCASE`, HostFindSortInstall: `installed COLLATE debver`,
		HostFindSortFixed: `fixed COLLATE debver`, HostFindSortStatus: `assessed*2+ai`, HostFindSortFirst: `seen`,
	}[f.Sort]
	dir := ` ASC`
	if f.Desc {
		dir = ` DESC`
	}
	if key == "" {
		key, dir = `tier`, ` ASC`
	}
	return ` ORDER BY ` + key + dir + `, tier, sevrank, vuln, pkg, cont, installed`
}

// useHostListWindow lets the tests switch the one-evaluation page off (the total then comes from a second
// evaluation of the CTE, as before).
var useHostListWindow = true

// HostFindingsPageScoped returns the page of the findings of host that match
// f, starting at offset, and the number of matching rows.
func (s *Store) HostFindingsPageScoped(ctx context.Context, sc Scope, host string, f HostFindFilter, offset, limit int) (HostFindPage, error) {
	if ok, err := s.hostVisible(ctx, sc, host); err != nil || !ok {
		if err == nil {
			err = ErrHostNotVisible
		}
		return HostFindPage{}, err
	}
	var pg HostFindPage
	args, err := s.hostFindBase(ctx, host, f.AIVulns, f.Inactive)
	if err != nil {
		return pg, err
	}
	where, args := f.where(args)
	// One evaluation of the CTE gives the page and the total: f is materialized once and read twice (the count
	// of the rows that match the filter, and the page). useHostListWindow=false is the old path: two evaluations.
	var rows []HostFinding
	total := -1
	scanRow := func(r *sql.Rows, h *HostFinding) error {
		var tier int
		var assessed, ai, kin, rbt, low bool
		var vs, vt, vsrc, vu string
		var n int
		dst := []any{&h.Source, &h.Container, &h.Image, &h.Eco, &h.VulnID, &h.Pkg, &h.Installed, &h.Fixed, &h.Severity, &tier, &h.FirstSeen, &h.Title, &h.Path, &assessed, &ai, &kin, &rbt, &vs, &vt, &vsrc, &vu, &low, &h.Waiting}
		if useHostListWindow {
			dst = append(dst, &n)
		}
		if err := r.Scan(dst...); err != nil {
			return err
		}
		if useHostListWindow {
			total = n
		}
		h.Vex = vexOf(vs, vt, vsrc, vu, low)
		h.RebootPending = rbt
		h.Tier = Tiers[min(max(tier, 0), len(Tiers)-1)]
		h.Assessed, h.AIHint, h.KernelInactive = assessed, ai, kin
		return nil
	}
	cols := `src, cont, repo, eco, vuln, pkg, installed, fixed, severity, tier, seen, title, path, assessed, ai, kin, rbt, vexs, vext, vexsrc, vexu, vexlow, waiting`
	if useHostListWindow {
		cols += `, (SELECT COUNT(*) FROM f` + where + `)`
	} else {
		if err := s.q().QueryRowContext(ctx, s.hostFindCTE()+` SELECT COUNT(*) FROM f`+where, args...).Scan(&pg.Total); err != nil {
			return pg, err
		}
		total = pg.Total
		if pg.Total == 0 || offset >= pg.Total {
			return pg, nil
		}
	}
	cte := s.hostFindCTE()
	if useHostListWindow { // f is read twice (the total and the page): build it once
		cte = strings.Replace(cte, "\n), f AS (", "\n), f AS MATERIALIZED (", 1)
	}
	rows, err = queryAll(ctx, s.q(), cte+` SELECT `+cols+` FROM f`+where+f.order()+
		` LIMIT `+itoa(limit)+` OFFSET `+itoa(offset),
		scanRow, args...)
	if err != nil {
		return pg, err
	}
	if useHostListWindow && len(rows) == 0 { // an offset past the end (or no match): the count needs its own read
		if err := s.q().QueryRowContext(ctx, s.hostFindCTE()+` SELECT COUNT(*) FROM f`+where, args...).Scan(&pg.Total); err != nil {
			return pg, err
		}
		return pg, nil
	}
	pg.Total = total
	// first seen of the container findings of the page: derived from the history (one query)
	var keys []ctrSeenKey
	for _, r := range rows {
		if r.Source == SrcContainer {
			keys = append(keys, ctrSeenKey{host, r.Container, r.VulnID, r.Pkg})
		}
	}
	if len(keys) > 0 {
		seen, err := s.containerFirstSeen(ctx, keys)
		if err != nil {
			return pg, err
		}
		for i := range rows {
			if v, ok := seen[ctrSeenKey{host, rows[i].Container, rows[i].VulnID, rows[i].Pkg}]; ok && rows[i].Source == SrcContainer {
				rows[i].FirstSeen, rows[i].SeenSinceStart = seenString(v.At), v.SinceStart
			}
		}
	}
	pg.Rows = rows
	return pg, nil
}

// HostFindingSummaryScoped counts the findings of host without any filter.
func (s *Store) HostFindingSummaryScoped(ctx context.Context, sc Scope, host string, aiVulns []string, inactive map[[2]string]bool) (HostFindSummary, error) {
	var sum HostFindSummary
	if ok, err := s.hostVisible(ctx, sc, host); err != nil || !ok {
		if err == nil {
			err = ErrHostNotVisible
		}
		return sum, err
	}
	args, err := s.hostFindBase(ctx, host, aiVulns, inactive)
	if err != nil {
		return sum, err
	}
	// One pass over the finding rows, grouped by source (the counts are summed here): the
	// numbers and the list of sources came from two passes before.
	type srcRow struct {
		src, cont                                                                   string
		open, assessed, ai, fa, fn, now, soon, plan, watch, parked, parkedCrit, reb int
		cOpen, cFix                                                                 int
		sev                                                                         [5]int
	}
	rows, err := queryAll(ctx, s.q(), s.hostFindCTE()+` SELECT src, cont, COALESCE(SUM(assessed=0 AND parked=0),0), COALESCE(SUM(assessed=1),0), COALESCE(SUM(assessed=0 AND ai=1),0),
 COALESCE(SUM(assessed=0 AND parked=0 AND hasfix=1),0), COALESCE(SUM(assessed=0 AND hasfix=0),0),
 COALESCE(SUM(assessed=0 AND parked=0 AND sevrank=0),0), COALESCE(SUM(assessed=0 AND parked=0 AND sevrank=1),0), COALESCE(SUM(assessed=0 AND parked=0 AND sevrank=2),0),
 COALESCE(SUM(assessed=0 AND parked=0 AND sevrank=3),0), COALESCE(SUM(assessed=0 AND parked=0 AND sevrank>=4),0),
 COALESCE(SUM(assessed=0 AND parked=0 AND tier=0),0), COALESCE(SUM(assessed=0 AND parked=0 AND tier=1),0), COALESCE(SUM(assessed=0 AND parked=0 AND tier=2),0), COALESCE(SUM(assessed=0 AND parked=0 AND tier>=3),0),
 COALESCE(SUM(assessed=0 AND parked=1),0), COALESCE(SUM(assessed=0 AND parked=1 AND sevrank=0),0), COALESCE(SUM(assessed=0 AND rbt=1),0),
 COALESCE(SUM(assessed=0 AND parked=0 AND src='container'),0), COALESCE(SUM(assessed=0 AND parked=0 AND src='container' AND hasfix=1),0)
 FROM f GROUP BY src, cont ORDER BY src, cont`,
		func(r *sql.Rows, v *srcRow) error {
			return r.Scan(&v.src, &v.cont, &v.open, &v.assessed, &v.ai, &v.fa, &v.fn, &v.sev[0], &v.sev[1], &v.sev[2], &v.sev[3], &v.sev[4],
				&v.now, &v.soon, &v.plan, &v.watch, &v.parked, &v.parkedCrit, &v.reb, &v.cOpen, &v.cFix)
		}, args...)
	if err != nil {
		return sum, err
	}
	for _, v := range rows {
		sum.Open += v.open
		sum.Assessed += v.assessed
		sum.AIHints += v.ai
		sum.FixAvail += v.fa
		sum.FixNone += v.fn
		sum.Now += v.now
		sum.Soon += v.soon
		sum.PlanOnly += v.plan
		sum.Watch += v.watch
		sum.ContainerOpen += v.cOpen
		sum.ContainerFix += v.cFix
		sum.Parked += v.parked
		sum.ParkedCritical += v.parkedCrit
		sum.Reboot += v.reb
		for i := range v.sev {
			sum.Sev[i] += v.sev[i]
		}
		if v.open > 0 { // a source with no open finding is not listed
			c := SourceCount{Source: v.src, Container: v.cont, Open: v.open}
			if c.Source == SrcContainer {
				c.Source = "container:" + c.Container
			}
			sum.Sources = append(sum.Sources, c)
		}
	}
	return sum, err
}

// ---- software inventory ----

// Origin filter values of HostSoftwareFilter.
const (
	OriginAll        = ""
	OriginUpgradable = "upgradable"
	OriginOutside    = "outside"
	OriginUnmanaged  = "unmanaged"
	OriginLanguage   = "language"
	OriginPHP        = "php"
	// OriginSandboxed filters the snaps, flatpaks and AppImages.
	OriginSandboxed = "sandboxed"
	// OriginClassified filters the files the agent classified (own script, Compose project, data folder): not third-party
	// software and not counted as unknown (OriginUnmanaged).
	OriginClassified = "classified"
)

// Sort keys of HostSoftwareFilter.
const (
	SoftSortName    = "name"
	SoftSortVersion = "version"
	SoftSortOrigin  = "origin"
	SoftSortUpdate  = "update"
	SoftSortCVEs    = "cves"
	SoftSortPath    = "path"
	SoftSortChanged = "changed"
)

// HostSoftwareFilter filters and orders the software inventory of one host.
type HostSoftwareFilter struct {
	Origin string // Origin*
	Query  string // substring of name, version or path
	Sort   string
	Desc   bool
	// CoveredApps are the keys (CoveredAppKey) of the PHP applications whose advisory source
	// is confirmed (AppView.Covered); every other application is "not scanned".
	CoveredApps []string
}

// SoftwareRow is one item of the inventory of a host.
type SoftwareRow struct {
	Kind    string // dist | outside | file | proc | pypi | npm | composer | php | plugin
	Name    string
	Version string
	Origin  string // label: Distribution, Other repository x, File outside the package manager, ...
	// Known is "known source: <name>, tracked" when the repository of an outside package is in the
	// known-repository list. A label only: Scanned is not changed by it.
	Known  string
	Update string // candidate version, or the fix of a language package ("" = none known)
	Path   string
	// Scanned: the CVE scan covers the item. When false, Open is meaningless
	// ("not scanned", never 0).
	Scanned bool
	Open    int
	// Worst is the severity rank (0 CRITICAL .. 4) of the worst open CVE.
	Worst int
	Arch  string
	// Findings: the findings tab filter that lists the CVEs of the item ("os", "lang" or "php").
	FindSource string
	// Binaries is the number of binary packages the row stands for: more than 1 for a
	// kernel build (one row per source build, like the Kernels card of the overview).
	// Build is its source name and version, separated by the byte 0x1f ("" otherwise).
	Binaries int
	Build    string
	// ChangedAt is the Unix time of the last install or version change of the package on this
	// host in the package change log (0 = none observed: unknown, not "never updated").
	ChangedAt int64
}

// Coverage states of a software item. "not scanned" is never "clean".
const (
	CoverNotScanned = "not scanned"
	CoverClean      = "covered, no findings"
	CoverFindings   = "findings"
)

// Coverage returns the coverage state of the item: not scanned (no data
// source could check it), covered with no findings, or findings present.
func (r SoftwareRow) Coverage() string {
	switch {
	case !r.Scanned:
		return CoverNotScanned
	case r.Open > 0:
		return CoverFindings
	}
	return CoverClean
}

// BuildLabel is the kernel build of the row as "linux 6.8.0-87.88" ("" for another item).
func (r SoftwareRow) BuildLabel() string { return strings.Replace(r.Build, "\x1f", " ", 1) }

// ChangedLabel is the day of the last observed change ("" = none observed).
func (r SoftwareRow) ChangedLabel() string {
	if r.ChangedAt <= 0 {
		return ""
	}
	return time.Unix(r.ChangedAt, 0).UTC().Format("2006-01-02")
}

// ChangedTitle is the exact time of the last observed change for a tooltip.
func (r SoftwareRow) ChangedTitle() string {
	if r.ChangedAt <= 0 {
		return ""
	}
	return time.Unix(r.ChangedAt, 0).UTC().Format("2006-01-02 15:04") + " UTC"
}

// HasUpdateColumn reports whether the row is a package that apt can offer an update for.
func (r SoftwareRow) HasUpdateColumn() bool { return r.Kind == "dist" || r.Kind == "outside" }

// OriginCount is a chip of the software page.
type OriginCount struct {
	Origin string
	N      int
}

// HostSoftwarePage is one page of the software inventory.
type HostSoftwarePage struct {
	Rows  []SoftwareRow
	Total int
}

// hostSoftCTE is the union of the inventory of one host. ?1 host, ?2 now,
// ?3 JSON array of the covered applications (CoveredAppKey), ?4 github-repo ecosystem, ?5 JSON of silenced asset/CVE keys (silencedPairs).
// homeDir is the parent of the user home folders (no trailing slash: the public export leak scan).
const homeDir = "/home"

// confScannedSQL: the confirmation uc of a software row was matched against fresh NVD data. A row with open findings
// shows them in any case (CTE s); old findings alone never make a zero count clean.
const confScannedSQL = `uc.id IS NOT NULL AND (EXISTS (SELECT 1 FROM assets a JOIN feed_state fs ON fs.name='` + FeedPrefixNVD + `'||uc.cpe_part||':'||uc.cpe_vendor||':'||uc.cpe_product
    WHERE a.id='` + unmanagedAssetPrefix + `'||uc.id AND a.nvd_matched=1 AND ` + nvdFresh + `))`

const hostSoftCTE = `WITH cur AS MATERIALIZED (
 SELECT a.vuln_id AS v FROM assessments a WHERE a.host=?1 AND a.image='' AND a.state='not_affected' AND a.expires_at>?2
  AND a.id=(SELECT MAX(x.id) FROM assessments x WHERE x.host=a.host AND x.image=a.image AND x.vuln_id=a.vuln_id)
), hh AS MATERIALIZED (
 -- scanned: a scan succeeded. complete: a scan of the last day judged the whole current package list, so "no
 -- findings" means clean.
 -- langcur: the language list is at most a day old.
 SELECT h.origin_state, h.files_state, h.procs_state, h.lang_state, h.sandboxed_state, EXISTS(SELECT 1 FROM scan_state WHERE host=?1 AND ok=1) AS scanned,
  EXISTS(SELECT 1 FROM scan_state so WHERE so.host=h.name AND so.ok=1 AND so.limits='' AND so.inv_key=h.inv_key AND so.zabbix_id=h.zabbix_id
    AND julianday(so.last_ok_at) BETWEEN julianday(?2,'-24 hours') AND julianday(?2,'+1 hour'))
   AND h.rejected_lines=0 AND ` + thirdCurrentSQL + ` AS complete,
  COALESCE(julianday(h.lang_at) BETWEEN julianday(?2,'-24 hours') AND julianday(?2,'+1 hour'), 0) AS langcur
 FROM hosts h WHERE h.name=?1
), fc AS MATERIALIZED (
 -- a vendor-repository finding (nvd-cpe) belongs to the OS package: a CVE of both counts once
 SELECT CASE ecosystem WHEN 'nvd-cpe' THEN 'os' ELSE ecosystem END AS eco, pkg, COUNT(DISTINCT vuln_id) AS n, MAX(ecosystem='nvd-cpe') AS cpe,
  MIN(CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END) AS worst,
  MAX(CASE WHEN fixed_version<>'' THEN fixed_version END) AS fix
 FROM findings WHERE host=?1 AND vuln_id NOT IN (SELECT v FROM cur) GROUP BY 1, 2
), fcv AS MATERIALIZED (
 -- per installed version: two versions of one dependency do not share their findings
 SELECT ecosystem AS eco, pkg, installed, COUNT(DISTINCT vuln_id) AS n,
  MIN(CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END) AS worst,
  MAX(CASE WHEN fixed_version<>'' THEN fixed_version END) AS fix
 FROM findings WHERE host=?1 AND ecosystem<>'os' AND vuln_id NOT IN (SELECT v FROM cur) GROUP BY ecosystem, pkg, installed
), pc AS MATERIALIZED (
 SELECT kind, name, MAX(observed_at) AS t FROM pkg_changes WHERE host_id=(SELECT id FROM hist_hosts WHERE name=?1) AND new_version<>'' GROUP BY kind, name
), od AS MATERIALIZED (
 SELECT name, MIN(origin) AS origin FROM out_of_distro WHERE host=?1 GROUP BY name
), tp AS MATERIALIZED (
 SELECT DISTINCT m.name, m.version FROM third_party_matches m WHERE m.host=?1 AND ` + thirdCoveredSQL + `
), up AS MATERIALIZED (
 SELECT name, MIN(candidate) AS cand FROM upgradable WHERE host=?1 GROUP BY name
), fk AS MATERIALIZED (
 SELECT gs||char(31)||gv AS k, COUNT(DISTINCT vuln_id) AS n,
  MIN(CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END) AS worst
 FROM findings WHERE host=?1 AND ecosystem='os' AND vuln_id NOT IN (SELECT v FROM cur) GROUP BY gs, gv
), lm AS MATERIALIZED (
 -- software modules of the lang list: their findings are the NVD match of a mirror asset, done only when matched
 SELECT x.rid, x.ok,
  (SELECT COUNT(DISTINCT f.vuln_id) FROM asset_findings f WHERE f.asset_id=x.aid AND f.state IN ('affected','assess') AND ` + silencedKeySQL + ` NOT IN (SELECT value FROM json_each(?5))
    AND NOT EXISTS (SELECT 1 FROM findings d WHERE d.host=?1 AND d.ecosystem=x.eco AND d.pkg=x.pkg AND d.installed=x.ver AND d.vuln_id=f.vuln_id)) AS n,
  (SELECT MIN(CASE f.severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END) FROM asset_findings f WHERE f.asset_id=x.aid AND f.state IN ('affected','assess') AND ` + silencedKeySQL + ` NOT IN (SELECT value FROM json_each(?5))) AS worst
 FROM (SELECT l.rowid AS rid, l.ecosystem AS eco, l.name AS pkg, l.version AS ver, ` + moduleAssetSQL + ` AS aid,
   EXISTS (SELECT 1 FROM assets a JOIN feed_state fs ON fs.name='` + FeedPrefixNVD + `a:'||a.cpe_vendor||':'||a.cpe_product
     WHERE l.cpe_vendor<>'' AND a.id=` + moduleAssetSQL + ` AND a.nvd_matched=1 AND ` + nvdFresh + `) AS ok
   FROM lang_packages l JOIN hosts h ON h.name=l.host WHERE l.host=?1 AND ` + nvdModuleRow + `) x
), s0 AS (
 SELECT CASE WHEN od.name IS NOT NULL AND (SELECT origin_state FROM hh)='ok' THEN 'outside' ELSE 'dist' END AS kind, p.name AS name, p.version AS version,
  CASE WHEN od.name IS NOT NULL AND (SELECT origin_state FROM hh)='ok' THEN 'Other repository ' || od.origin ELSE 'Distribution' END AS origin,
  COALESCE(ua.cand,up.cand,'') AS upd, '' AS path, p.arch AS arch,
  CASE WHEN od.name IS NOT NULL AND (SELECT origin_state FROM hh)='ok' THEN tp.name IS NOT NULL OR COALESCE(fc.cpe,0) OR (COALESCE(fc.n,0)>0 AND (SELECT scanned FROM hh)) ELSE (SELECT complete AND origin_state='ok' FROM hh) END AS scanned,
  CASE WHEN kg.k<>'' THEN COALESCE(fk.n,0) ELSE COALESCE(fc.n,0) END AS n, CASE WHEN kg.k<>'' THEN COALESCE(fk.worst,5) ELSE COALESCE(fc.worst,5) END AS worst, 'os' AS fsrc, kg.k AS kg, p.source_version AS sv, COALESCE(dc.t,0) AS chg
 FROM packages p LEFT JOIN pc dc ON dc.kind='os' AND dc.name=p.name LEFT JOIN od ON od.name=p.name LEFT JOIN up ON up.name=p.name LEFT JOIN up ua ON ua.name=p.name||':'||p.arch LEFT JOIN fc ON fc.eco='os' AND fc.pkg=p.name LEFT JOIN tp ON tp.name=p.name AND tp.version=p.version
 JOIN (SELECT p2.rowid AS rid, CASE WHEN p2.name GLOB 'linux-image-[0-9]*' OR p2.name GLOB 'linux-image-unsigned-[0-9]*' OR p2.name GLOB 'linux-headers-[0-9]*' OR p2.name GLOB 'linux-modules-[0-9]*'
   OR p2.name GLOB 'linux-modules-extra-[0-9]*' OR p2.name GLOB 'linux-modules-iwlwifi-[0-9]*' OR p2.name GLOB 'linux-buildinfo-[0-9]*' OR p2.name GLOB 'linux-source-[0-9]*'
   OR p2.name GLOB 'linux-tools-[0-9]*' OR p2.name GLOB 'linux-cloud-tools-[0-9]*' OR p2.name GLOB 'proxmox-kernel-[0-9]*' OR p2.name GLOB 'proxmox-headers-[0-9]*'
   OR p2.name GLOB 'pve-kernel-[0-9]*' OR p2.name GLOB 'pve-headers-[0-9]*'
   OR p2.name IN ('linux-libc-dev','linux-tools-common','linux-cloud-tools-common')
   THEN CASE WHEN p2.source_name<>'' THEN p2.source_name ELSE p2.name END || char(31) || CASE WHEN p2.source_name<>'' THEN p2.source_version ELSE p2.version END ELSE '' END AS k
   FROM packages p2 WHERE p2.host=?1) kg ON kg.rid=p.rowid
 LEFT JOIN fk ON fk.k=kg.k
 WHERE p.host=?1
 UNION ALL
 SELECT 'outside', o.name, o.version, 'Other repository ' || o.origin, '', '', '', 0, 0, 5, '', '', '', 0
 FROM out_of_distro o WHERE o.host=?1 AND (SELECT origin_state FROM hh)='ok' AND NOT EXISTS (SELECT 1 FROM packages p WHERE p.host=?1 AND p.name=o.name)
 UNION ALL
 SELECT CASE u.kind WHEN 'file' THEN CASE WHEN u.class<>'' THEN 'known' ELSE 'file' END ELSE 'proc' END, u.path, COALESCE(uc.version,''), CASE
   WHEN u.class='own-script' THEN 'Own script (no package, not third-party software)'
   WHEN u.class='compose-stack' THEN 'Compose project (its containers are scanned apart)'
   WHEN u.class='data-dir' THEN 'Data folder (no program in it)'
   WHEN u.path GLOB '/tmp/*' OR u.path GLOB '/var/tmp/*' OR u.path GLOB '/dev/shm/*' THEN CASE u.kind WHEN 'file' THEN 'File in a temporary folder - check it' ELSE 'Program from a temporary folder - security signal' END
   WHEN u.path LIKE '% (deleted)' THEN 'Deleted program that still runs - security signal'
   WHEN u.path GLOB '` + homeDir + `/*' OR u.path GLOB '/root/*' THEN CASE u.kind WHEN 'file' THEN 'File in a user folder, outside the package manager' ELSE 'Program from a user folder, outside the package manager' END
   ELSE CASE u.kind WHEN 'file' THEN 'File outside the package manager' ELSE 'Program outside the package manager' END END, '', u.path, '',
  -- an admin confirmed the product: the NVD data of its CPE was fetched at least once, so the scan covers it (findings come from the asset match)
  ` + confScannedSQL + `,
  CASE WHEN uc.id IS NULL THEN 0 ELSE (SELECT COUNT(*) FROM asset_findings f WHERE f.asset_id='unmanaged:'||uc.id AND f.state IN ('affected','assess') AND ` + silencedKeySQL + ` NOT IN (SELECT value FROM json_each(?5))) END,
  CASE WHEN uc.id IS NULL THEN 5 ELSE (SELECT COALESCE(MIN(CASE f.severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END),5) FROM asset_findings f WHERE f.asset_id='unmanaged:'||uc.id AND f.state IN ('affected','assess') AND ` + silencedKeySQL + ` NOT IN (SELECT value FROM json_each(?5))) END,
  'conf', '', '', 0
 FROM unmanaged u
 LEFT JOIN unmanaged_confirmations uc ON uc.id=(` + confPickSQL + `)
 WHERE u.host=?1 AND ((u.kind='file' AND (SELECT files_state FROM hh)='ok') OR (u.kind='process' AND (SELECT procs_state FROM hh)='ok')) AND NOT ` + moduleExplainsSQL + `
 UNION ALL
 SELECT 'kmod', u.path, COALESCE(uc.version, u.version), 'Kernel module outside the package manager', '', u.file, '',
  ` + confScannedSQL + `,
  CASE WHEN uc.id IS NULL THEN 0 ELSE (SELECT COUNT(*) FROM asset_findings f WHERE f.asset_id='unmanaged:'||uc.id AND f.state IN ('affected','assess') AND ` + silencedKeySQL + ` NOT IN (SELECT value FROM json_each(?5))) END,
  CASE WHEN uc.id IS NULL THEN 5 ELSE (SELECT COALESCE(MIN(CASE f.severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END),5) FROM asset_findings f WHERE f.asset_id='unmanaged:'||uc.id AND f.state IN ('affected','assess') AND ` + silencedKeySQL + ` NOT IN (SELECT value FROM json_each(?5))) END,
  'conf', '', '', 0
 FROM (SELECT m.host AS host, 'kmod' AS kind, m.name AS path, m.version AS version, m.path AS file FROM kmod_modules m JOIN kmod_hosts kh ON kh.host=m.host AND kh.reason='' WHERE m.out_of_tree=1) u
 LEFT JOIN unmanaged_confirmations uc ON uc.id=(` + confPickSQL + `)
 WHERE u.host=?1
 UNION ALL
 SELECT CASE WHEN l.ecosystem='composer' AND l.path LIKE '%/vendor/composer/installed.php' THEN 'php' ELSE l.ecosystem END, l.name, l.version,
  CASE WHEN l.ecosystem='composer' AND l.path LIKE '%/vendor/composer/installed.php' THEN 'PHP application'
       ELSE CASE l.ecosystem WHEN 'pypi' THEN 'pip' WHEN 'probe' THEN 'program (version file)' ELSE l.ecosystem END END,
  CASE WHEN l.ecosystem='composer' AND l.path LIKE '%/vendor/composer/installed.php' THEN COALESCE(ga.fix,'') ELSE COALESCE(lf.fix,'') END, l.path, '',
  CASE WHEN l.ecosystem='composer' AND l.path LIKE '%/vendor/composer/installed.php' THEN (SELECT scanned AND langcur FROM hh) AND l.name||char(31)||l.version IN (SELECT value FROM json_each(?3))
       WHEN l.ecosystem='cpan' THEN 0 -- no vulnerability source reads Perl distributions: never "scanned"
       WHEN l.name='unparsed-lockfile' AND l.version='unknown' AND l.ecosystem IN ('cargo','golang','maven') THEN 0 -- the lockfile was not read
       WHEN l.role='app' AND l.ecosystem='gem' AND l.version='unknown' THEN 0
       WHEN lm.rid IS NOT NULL THEN lm.ok AND (SELECT langcur FROM hh)
       ELSE (SELECT complete AND langcur FROM hh) END,
  CASE WHEN l.ecosystem='composer' AND l.path LIKE '%/vendor/composer/installed.php' THEN COALESCE(ga.n,0) ELSE COALESCE(lf.n,0)+COALESCE(lm.n,0) END,
  CASE WHEN l.ecosystem='composer' AND l.path LIKE '%/vendor/composer/installed.php' THEN COALESCE(ga.worst,5) ELSE min(COALESCE(lf.worst,5),COALESCE(lm.worst,5)) END,
  CASE WHEN l.ecosystem='composer' AND l.path LIKE '%/vendor/composer/installed.php' THEN 'php' ELSE 'lang' END, '', '', COALESCE(lc.t,0)
 FROM lang_packages l LEFT JOIN pc lc ON lc.kind=l.ecosystem AND lc.name=l.name LEFT JOIN fcv lf ON lf.eco=l.ecosystem AND lf.pkg=l.name AND lf.installed=l.version LEFT JOIN fcv ga ON ga.eco=?4 AND ga.pkg=l.name AND ga.installed=l.version LEFT JOIN lm ON lm.rid=l.rowid
 WHERE l.host=?1 AND (SELECT lang_state FROM hh)='ok'
 UNION ALL
 -- plugins, themes and modules of web applications: no advisory source exists, so never scanned
 SELECT 'plugin', p.slug, p.version, 'Plugin of ' || p.app, '', p.path, '', 0, 0, 5, 'php', '', '', 0
 FROM app_plugins p WHERE p.host=?1 AND (SELECT lang_state FROM hh)='ok'
 UNION ALL
 -- snaps, flatpaks and AppImages: no product match, so never scanned (not covered, never clean)
 SELECT 'sandbox', a.name, a.version,
  CASE a.kind WHEN 'snap' THEN 'Snap' WHEN 'flatpak' THEN 'Flatpak' ELSE 'AppImage' END || CASE WHEN a.origin<>'' THEN ' ' || a.origin ELSE '' END,
  '', a.path, '', 0, 0, 5, 'sandbox', '', '', 0
 FROM sandboxed_apps a WHERE a.host=?1 AND (SELECT sandboxed_state FROM hh)='ok'
), s1 AS (
 SELECT s0.*, CASE WHEN kg<>'' THEN ROW_NUMBER() OVER (PARTITION BY kg ORDER BY (name GLOB 'linux-image-[0-9]*' OR name GLOB 'linux-image-unsigned-[0-9]*' OR name GLOB 'proxmox-kernel-[0-9]*' OR name GLOB 'pve-kernel-[0-9]*') DESC, name) ELSE 1 END AS rn,
  CASE WHEN kg<>'' THEN COUNT(*) OVER (PARTITION BY kg) ELSE 1 END AS nb,
  -- only the names of a kernel build are joined: the items without a build are one partition, and the list of
  -- all their names, copied for each of them, grew with the square of the package count
  CASE WHEN kg<>'' THEN group_concat(CASE WHEN kg<>'' THEN name END, ' ') OVER (PARTITION BY kg) ELSE name END AS members,
  CASE WHEN kg<>'' THEN MAX(upd) OVER (PARTITION BY kg) ELSE upd END AS gupd,
  CASE WHEN kg<>'' THEN MAX(chg) OVER (PARTITION BY kg) ELSE chg END AS gchg
 FROM s0
), s AS (
 -- an item with findings shows them, however incomplete the check was
 SELECT kind, name, version, origin, gupd AS upd, path, arch, scanned OR n>0 AS scanned, n, worst, fsrc, nb, members, kg, gchg AS chg FROM s1 WHERE rn=1
)`

// hostSoftFilterSQL filters the items: ?6 the origin chip (Origin*), ?7 the LIKE pattern of the search word
// ("" = no search).
const hostSoftFilterSQL = ` WHERE CASE ?6 WHEN '` + OriginUpgradable + `' THEN kind IN ('dist','outside') AND upd<>''
  WHEN '` + OriginOutside + `' THEN kind='outside'
  WHEN '` + OriginUnmanaged + `' THEN kind IN ('file','proc','kmod')
  WHEN '` + OriginLanguage + `' THEN kind IN ('pypi','npm','composer','gem','cpan')
  WHEN '` + OriginPHP + `' THEN kind IN ('php','plugin')
  WHEN '` + OriginSandboxed + `' THEN kind='sandbox'
  WHEN '` + OriginClassified + `' THEN kind='known'
  ELSE 1 END
 AND (?7='' OR name LIKE ?7 ESCAPE '\' COLLATE NOCASE OR members LIKE ?7 ESCAPE '\' COLLATE NOCASE OR version LIKE ?7 ESCAPE '\' COLLATE NOCASE OR path LIKE ?7 ESCAPE '\' COLLATE NOCASE)`

// hostSoftOrderSQL orders the items by ?8 (HostSoftwareFilter.sortCode: positive ascending, negative
// descending). The keys that are not selected are NULL for every item.
const hostSoftOrderSQL = ` ORDER BY CASE ?8 WHEN 1 THEN name END COLLATE NOCASE, CASE ?8 WHEN -1 THEN name END COLLATE NOCASE DESC,
 CASE ?8 WHEN 2 THEN version WHEN 3 THEN upd END COLLATE debver, CASE ?8 WHEN -2 THEN version WHEN -3 THEN upd END COLLATE debver DESC,
 CASE ?8 WHEN 4 THEN origin WHEN 5 THEN CASE WHEN scanned THEN n ELSE -1 END WHEN 6 THEN path WHEN 7 THEN chg END,
 CASE ?8 WHEN -4 THEN origin WHEN -5 THEN CASE WHEN scanned THEN n ELSE -1 END WHEN -6 THEN path WHEN -7 THEN chg END DESC,
 worst, name COLLATE NOCASE, version, arch, path`

// The statements over hostSoftCTE. Each is a constant text with every value bound, so that keepStmts holds a
// fixed set: compiling one of them costs several times what running it costs.
const (
	hostSoftCols = `kind, name, version, origin, upd, path, arch, scanned, n, worst, fsrc, nb, kg, chg`
	// one evaluation of the CTE gives the page and the total; ?9 limit, ?10 offset
	hostSoftPageSQL = hostSoftCTE + ` SELECT ` + hostSoftCols + `, COUNT(*) OVER () FROM s` + hostSoftFilterSQL + hostSoftOrderSQL + ` LIMIT ?9 OFFSET ?10`
	// the page of the two-evaluation path (useHostListWindow=false)
	hostSoftPagePlainSQL = hostSoftCTE + ` SELECT ` + hostSoftCols + ` FROM s` + hostSoftFilterSQL + hostSoftOrderSQL + ` LIMIT ?9 OFFSET ?10`
	hostSoftCountSQL     = hostSoftCTE + ` SELECT COUNT(*) FROM s` + hostSoftFilterSQL
	// the count of all items and the counts of the origin chips
	hostSoftAllSQL   = hostSoftCTE + ` SELECT COUNT(*) FROM s`
	hostSoftChipsSQL = hostSoftCTE + ` SELECT COUNT(*), SUM(kind IN ('dist','outside') AND upd<>''), SUM(kind='outside'), SUM(kind IN ('file','proc','kmod')),
 SUM(kind IN ('pypi','npm','composer','gem','cpan')), SUM(kind IN ('php','plugin')), SUM(kind='sandbox'), SUM(kind='known') FROM s`
)

// filterArgs appends the parameters ?6 and ?7 of hostSoftFilterSQL.
func (f HostSoftwareFilter) filterArgs(args []any) []any {
	like := ""
	if q := strings.TrimSpace(f.Query); q != "" {
		if r := []rune(q); len(r) > maxQueryRunes {
			q = string(r[:maxQueryRunes])
		}
		like = "%" + likeEscape(q) + "%"
	}
	return append(args, f.Origin, like)
}

// sortCode is the parameter ?8 of hostSoftOrderSQL. Without a known sort key the items with the most open
// CVEs come first.
func (f HostSoftwareFilter) sortCode() int {
	code := map[string]int{SoftSortName: 1, SoftSortVersion: 2, SoftSortUpdate: 3, SoftSortOrigin: 4, SoftSortCVEs: 5, SoftSortPath: 6, SoftSortChanged: 7}[f.Sort]
	switch {
	case code == 0:
		return -5
	case f.Desc:
		return -code
	}
	return code
}

// hostSoftArgs binds the parameters of hostSoftCTE; ?5 is the JSON of the asset/CVE keys a valid review silences.
// Call it inside readSnapshot, so that the reviews and the findings are read from the same state.
func (s *Store) hostSoftArgs(ctx context.Context, sc Scope, host string, covered []string) ([]any, error) {
	silenced, err := s.silencedPairs(ctx, sc.only(host))
	if err != nil {
		return nil, err
	}
	return []any{host, s.nowStr(), jsonStrings(covered), EcoGitHubRepo, silenced}, nil
}

// keepHostSoft prepares the statements over the software of one host: queries and the read of the reviews
// that hostSoftArgs makes. Call it before the transaction that runs them.
func (s *Store) keepHostSoft(ctx context.Context, sc Scope, host string, queries ...string) error {
	return s.keepStmts(ctx, append(queries, silencedSQL(hostLinksSQL(sc.only(host)), linkedAssetsSQL))...)
}

// HostSoftwarePageScoped returns the page of the software inventory of host.
func (s *Store) HostSoftwarePageScoped(ctx context.Context, sc Scope, host string, f HostSoftwareFilter, offset, limit int) (HostSoftwarePage, error) {
	var pg HostSoftwarePage
	if ok, err := s.hostVisible(ctx, sc, host); err != nil || !ok {
		if err == nil {
			err = ErrHostNotVisible
		}
		return pg, err
	}
	if err := s.keepHostSoft(ctx, sc, host, hostSoftPageSQL, hostSoftPagePlainSQL, hostSoftCountSQL); err != nil {
		return pg, err
	}
	err := s.readSnapshot(ctx, func(st *Store) (err error) {
		pg, err = st.hostSoftwarePage(ctx, sc, host, f, offset, limit)
		return err
	})
	return pg, err
}

// hostSoftwarePage reads the page; s is the copy of readSnapshot.
func (s *Store) hostSoftwarePage(ctx context.Context, sc Scope, host string, f HostSoftwareFilter, offset, limit int) (HostSoftwarePage, error) {
	var pg HostSoftwarePage
	base, err := s.hostSoftArgs(ctx, sc, host, f.CoveredApps)
	if err != nil {
		return pg, err
	}
	args := f.filterArgs(base)
	total := -1
	page := hostSoftPageSQL
	if !useHostListWindow {
		page = hostSoftPagePlainSQL
		if err := s.kept().QueryRowContext(ctx, hostSoftCountSQL, args...).Scan(&pg.Total); err != nil {
			return pg, err
		}
		if pg.Total == 0 || offset >= pg.Total {
			return pg, nil
		}
	}
	pg.Rows, err = queryAll(ctx, s.kept(), page,
		func(r *sql.Rows, x *SoftwareRow) error {
			dst := []any{&x.Kind, &x.Name, &x.Version, &x.Origin, &x.Update, &x.Path, &x.Arch, &x.Scanned, &x.Open, &x.Worst, &x.FindSource, &x.Binaries, &x.Build, &x.ChangedAt}
			if useHostListWindow {
				dst = append(dst, &total)
			}
			return r.Scan(dst...)
		}, append(slices.Clip(args), f.sortCode(), limit, offset)...)
	if err != nil {
		return pg, err
	}
	if useHostListWindow {
		pg.Total = total
		if len(pg.Rows) == 0 { // an offset past the end (or no match): the count needs its own read
			pg.Total = 0
			err = s.kept().QueryRowContext(ctx, hostSoftCountSQL, args...).Scan(&pg.Total)
		}
	}
	return pg, err
}

// HostSoftwareCountsScoped counts the inventory of host per origin chip (no
// text filter). The first entry is "all".
func (s *Store) HostSoftwareCountsScoped(ctx context.Context, sc Scope, host string, covered []string) ([]OriginCount, error) {
	if ok, err := s.hostVisible(ctx, sc, host); err != nil || !ok {
		if err == nil {
			err = ErrHostNotVisible
		}
		return nil, err
	}
	var all, upg, out, unm, lang, php, sbx, known sql.NullInt64
	if err := s.keepHostSoft(ctx, sc, host, hostSoftChipsSQL); err != nil {
		return nil, err
	}
	err := s.readSnapshot(ctx, func(st *Store) error {
		args, err := st.hostSoftArgs(ctx, sc, host, covered)
		if err != nil {
			return err
		}
		return st.kept().QueryRowContext(ctx, hostSoftChipsSQL, args...).Scan(&all, &upg, &out, &unm, &lang, &php, &sbx, &known)
	})
	if err != nil {
		return nil, err
	}
	return []OriginCount{{OriginAll, int(all.Int64)}, {OriginUpgradable, int(upg.Int64)}, {OriginOutside, int(out.Int64)},
		{OriginUnmanaged, int(unm.Int64)}, {OriginLanguage, int(lang.Int64)}, {OriginPHP, int(php.Int64)}, {OriginSandboxed, int(sbx.Int64)}, {OriginClassified, int(known.Int64)}}, nil
}

// ---- tab counts, assessments, proposals ----

// HostTabs are the counts on the tabs of the host header.
type HostTabs struct {
	Findings, Software, Containers, Facts int
}

// HostTabsScoped returns the badge counts of the host header: open findings,
// software items, containers, and facts plus assessments. The image findings are counted from
// image_summary (one row for each digest) minus the ones an assessment takes out, not row by row.
func (s *Store) HostTabsScoped(ctx context.Context, sc Scope, host string) (HostTabs, error) {
	var t HostTabs
	if ok, err := s.hostVisible(ctx, sc, host); err != nil || !ok {
		if err == nil {
			err = ErrHostNotVisible
		}
		return t, err
	}
	err := s.q().QueryRowContext(ctx, `
WITH cur AS MATERIALIZED (
 SELECT a.image AS im, a.vuln_id AS v FROM assessments a WHERE a.host=?1 AND a.state='not_affected' AND a.expires_at>?2
  AND a.id=(SELECT MAX(x.id) FROM assessments x WHERE x.host=a.host AND x.image=a.image AND x.vuln_id=a.vuln_id)
)
SELECT
 (SELECT COUNT(*) FROM finding_groups g WHERE g.host=?1 AND NOT EXISTS(SELECT 1 FROM cur WHERE im='' AND v=g.vuln_id)
   AND NOT (g.hasfix=0 AND ?3<>'' AND g.first_seen<>'' AND g.first_seen<?3))
 + (SELECT COALESCE(SUM(d.crit+d.high+d.med+d.low+d.unk),0) FROM containers c JOIN image_scans sc ON sc.digest=c.image_digest AND sc.ok=1
     JOIN image_summary d ON d.digest=c.image_digest WHERE c.host=?1 AND c.ref_ok=1)
 - (SELECT COUNT(*) FROM containers c JOIN image_scans sc ON sc.digest=c.image_digest AND sc.ok=1
     JOIN cur ON cur.im<>'' AND cur.im=`+containerRepoSQL("c")+` JOIN image_findings i ON i.digest=c.image_digest AND i.vuln_id=cur.v WHERE c.host=?1 AND c.ref_ok=1),
 0,
 (SELECT COUNT(*) FROM containers WHERE host=?1),
 (SELECT COUNT(*) FROM host_facts WHERE host=?1) + (SELECT COUNT(*) FROM cur)`, host, s.nowStr(), s.parkCutoff()).
		Scan(&t.Findings, &t.Software, &t.Containers, &t.Facts)
	if err != nil {
		return t, err
	}
	// The software count is the number of rows the Software tab lists (the binary
	// packages of one kernel build are one row), so the badge equals "All N" there.
	if err := s.keepHostSoft(ctx, sc, host, hostSoftAllSQL); err != nil {
		return t, err
	}
	err = s.readSnapshot(ctx, func(st *Store) error {
		args, err := st.hostSoftArgs(ctx, sc, host, nil)
		if err != nil {
			return err
		}
		return st.kept().QueryRowContext(ctx, hostSoftAllSQL, args...).Scan(&t.Software)
	})
	return t, err
}

// HostAssessment is a current not_affected assessment of a host's finding, a
// host package finding (Image "") or a container image finding.
type HostAssessment struct {
	VulnID, Image, Severity, Pkg          string
	Justification, Note, Actor, CreatedAt string
	ExpiresAt                             string
}

// HostAssessmentsScoped lists the findings of host that are currently
// assessed not affected (host findings and image findings).
func (s *Store) HostAssessmentsScoped(ctx context.Context, sc Scope, host string) ([]HostAssessment, error) {
	if ok, err := s.hostVisible(ctx, sc, host); err != nil || !ok {
		if err == nil {
			err = ErrHostNotVisible
		}
		return nil, err
	}
	return queryAll(ctx, s.q(), `
SELECT a.vuln_id, a.image, a.justification, a.note, a.actor, a.created_at, a.expires_at,
 COALESCE(CASE WHEN a.image='' THEN (SELECT g.severity FROM finding_groups g WHERE g.host=a.host AND g.vuln_id=a.vuln_id ORDER BY g.sevrank LIMIT 1)
               ELSE (SELECT i.severity FROM containers c JOIN image_scans sc ON sc.digest=c.image_digest AND sc.ok=1 JOIN image_findings i ON i.digest=c.image_digest WHERE c.host=a.host AND c.ref_ok=1 AND `+containerRepoSQL("c")+`=a.image AND i.vuln_id=a.vuln_id ORDER BY i.sevrank LIMIT 1) END, ''),
 COALESCE(CASE WHEN a.image='' THEN (SELECT g.pkg FROM finding_groups g WHERE g.host=a.host AND g.vuln_id=a.vuln_id ORDER BY g.sevrank LIMIT 1)
               ELSE (SELECT i.pkg FROM containers c JOIN image_scans sc ON sc.digest=c.image_digest AND sc.ok=1 JOIN image_findings i ON i.digest=c.image_digest WHERE c.host=a.host AND c.ref_ok=1 AND `+containerRepoSQL("c")+`=a.image AND i.vuln_id=a.vuln_id ORDER BY i.sevrank LIMIT 1) END, '')
FROM assessments a WHERE a.host=?1 AND a.state='not_affected' AND a.expires_at>?2
 AND a.id=(SELECT MAX(x.id) FROM assessments x WHERE x.host=a.host AND x.image=a.image AND x.vuln_id=a.vuln_id)
ORDER BY a.created_at DESC, a.vuln_id`,
		func(r *sql.Rows, h *HostAssessment) error {
			return r.Scan(&h.VulnID, &h.Image, &h.Justification, &h.Note, &h.Actor, &h.CreatedAt, &h.ExpiresAt, &h.Severity, &h.Pkg)
		}, host, s.nowStr())
}

// ListOpenProposalsHostScoped returns the open proposals of one host, oldest first.
func (s *Store) ListOpenProposalsHostScoped(ctx context.Context, sc Scope, host string) ([]Proposal, error) {
	return queryAll(ctx, s.q(), `SELECT `+proposalCols+` FROM proposals WHERE state=?1 AND host=?2 AND `+hostScopeSQL("host", "?3")+` ORDER BY id`,
		func(r *sql.Rows, p *Proposal) error { return scanProposal(r, p) }, StateOpen, host, sc.json())
}

// ---- applications and containers ----

// HostAppsScoped returns the detected PHP applications of host with their
// advisory coverage (the same views as HostDetail.AppViews).
func (s *Store) HostAppsScoped(ctx context.Context, sc Scope, host string) ([]AppView, error) {
	if ok, err := s.hostVisible(ctx, sc, host); err != nil || !ok {
		if err == nil {
			err = ErrHostNotVisible
		}
		return nil, err
	}
	return s.appViews(ctx, host)
}

// HostContainer is one row of the containers tab: the container, the state of
// its image scan and its open findings by severity (one set-based query, no
// per-container lookups).
type HostContainer struct {
	inventory.Container
	Scan, Reason, Source, Proxy string
	Limits                      []string
	// Sev counts the open findings by severity rank (0 CRITICAL .. 4 UNKNOWN);
	// valid only when Scan is ImageScanned or ImageLimited.
	Sev  [5]int
	Open int
}

// HostContainersScoped lists the containers of host, ordered by name.
func (s *Store) HostContainersScoped(ctx context.Context, sc Scope, host string) ([]HostContainer, error) {
	if ok, err := s.hostVisible(ctx, sc, host); err != nil || !ok {
		if err == nil {
			err = ErrHostNotVisible
		}
		return nil, err
	}
	type row struct {
		HostContainer
		ok     int
		errmsg string
		limits string
		source string
	}
	rows, err := queryAll(ctx, s.q(), `
SELECT c.name,c.image_ref,c.image_digest,c.compose_project,c.state,c.scan_ref,c.skip_reason,
  `+ctrScanOK+`, `+ctrScanErr+`, COALESCE(s.limits,''), COALESCE(s.source,''), c.stale_since
FROM containers c `+ctrScanJoin+`
WHERE c.host=? ORDER BY c.name`,
		func(r *sql.Rows, v *row) error {
			c := &v.Container
			return r.Scan(&c.Name, &c.ImageRef, &c.ImageDigest, &c.ComposeProject, &c.State, &c.ScanRef, &c.SkipReason, &v.ok, &v.errmsg, &v.limits, &v.source, &c.StaleSince)
		}, host)
	if err != nil {
		return nil, err
	}
	type cnt struct {
		cont string
		rank int
		n    int
	}
	counts, err := queryAll(ctx, s.q(), `
WITH cur AS MATERIALIZED (
 SELECT a.image AS im, a.vuln_id AS v FROM assessments a WHERE a.host=?1 AND a.image<>'' AND a.state='not_affected' AND a.expires_at>?2
  AND a.id=(SELECT MAX(x.id) FROM assessments x WHERE x.host=a.host AND x.image=a.image AND x.vuln_id=a.vuln_id)
)
SELECT c.name, i.sevrank, COUNT(*) FROM containers c JOIN image_scans sc ON sc.digest=c.image_digest AND sc.ok=1 JOIN image_findings i ON i.digest=c.image_digest WHERE c.host=?1 AND c.ref_ok=1
 AND NOT (`+containerRepoSQL("c")+`<>'' AND EXISTS(SELECT 1 FROM cur WHERE im=`+containerRepoSQL("c")+` AND v=i.vuln_id)) GROUP BY c.name, i.sevrank`,
		func(r *sql.Rows, c *cnt) error { return r.Scan(&c.cont, &c.rank, &c.n) }, host, s.nowStr())
	if err != nil {
		return nil, err
	}
	by := map[string]*[5]int{}
	for _, c := range counts {
		if by[c.cont] == nil {
			by[c.cont] = &[5]int{}
		}
		by[c.cont][min(max(c.rank, 0), 4)] += c.n
	}
	out := make([]HostContainer, 0, len(rows))
	for _, r := range rows {
		v := r.HostContainer
		v.Container = r.Container
		v.Source = r.source
		v.Proxy = images.ProxyPrefix(v.ImageRef, v.ScanRef)
		v.Scan, v.Reason, v.Limits = imageScanState(v.SkipReason, v.ScanRef, r.ok, r.limits, r.errmsg)
		if v.Scan == ImageScanned || v.Scan == ImageLimited {
			if a := by[v.Name]; a != nil {
				v.Sev = *a
			}
			for _, n := range v.Sev {
				v.Open += n
			}
		}
		out = append(out, v)
	}
	return out, nil
}
