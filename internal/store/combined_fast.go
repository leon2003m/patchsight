package store

import (
	"context"
	"database/sql"
	"slices"
	"strconv"
	"strings"

	"patchsight/internal/inventory"
)

// The /vulns list without loading every finding into memory.
//
// Host findings come from finding_groups (one row per counting unit, kept
// current by every write to findings): the counts are SQL aggregates over a
// covering index, the visible rows an ORDER BY ... LIMIT in the index order of
// the page. Only the few groups that depend on state outside the table are
// handled in Go: groups of kernel builds that may be "not booted" (candidates),
// and groups with a current assessment (listed in full anyway). Container image
// findings are few (one row per image finding, not per container), so they are
// read per digest and expanded to containers in Go, again without sorting every
// (container, finding) pair. listCombinedSlow is the straightforward version
// that the tests compare against.

// combAcc accumulates the counts of ListCombined by the rules of the page:
// Counts per tier ignore the priority and fix filters, FixCounts the fix
// filter, the unknown counts and Total every filter.
type combAcc struct {
	f   CombinedFilter
	out *CombinedList
	// exc collects the exception rows (see combined_page.go) for the CVE view.
	exc []excRow
	// countsOnly: the request asks for no rows of the list.
	countsOnly bool
}

func (a *combAcc) add(n int, container bool, tier string, hasFix, noteEmpty, unkVec, unkImp, parked bool) {
	if n <= 0 {
		return
	}
	keep := a.f.keepParked(parked)
	if keep {
		c := a.out.Counts[tier]
		if container {
			c.Container += n
		} else {
			c.Host += n
		}
		a.out.Counts[tier] = c
	}
	if a.f.Priority != "" && tier != a.f.Priority {
		return
	}
	switch {
	case !hasFix:
		a.out.FixCounts.None += n
		if parked {
			a.out.FixCounts.Parked += n
		}
	case noteEmpty:
		a.out.FixCounts.OS += n
	default:
		a.out.FixCounts.Manual += n
	}
	if (a.f.Fix == FixAvailable && !hasFix) || (a.f.Fix == FixNone && hasFix) || !keep {
		return
	}
	if unkVec {
		a.out.UnknownVector += n
	}
	if unkImp {
		a.out.UnknownImpact += n
	}
	a.out.Total += n
}

// kernelPkgWhere selects the packages hostKernelPackages reads (also the
// predicate of the partial index packages_kernel in migration 0033: keep the
// text identical).
const kernelPkgWhere = `name LIKE 'linux-image-%' OR name LIKE 'proxmox-kernel-%' OR name LIKE 'pve-kernel-%'
   OR name LIKE 'linux-modules-%' OR name LIKE 'linux-headers-%' OR name LIKE 'linux-tools-%' OR name LIKE 'linux-cloud-tools-%'
   OR name LIKE 'linux-buildinfo-%' OR name LIKE 'linux-source-%' OR name LIKE 'proxmox-headers-%' OR name LIKE 'pve-headers-%'`

type hostKernel struct {
	m         map[[2]string]bool   // the candidates: inactive builds and builds waiting for a reboot
	inactive  map[[2]string]bool   // inactiveKernelsVirt's set
	pending   map[[2]string]string // RebootPendingBuilds
	container bool
}

// kernelSets computes inactiveKernelsVirt for every host that has kernel
// packages, in two queries.
func (s *Store) kernelSets(ctx context.Context) (map[string]*hostKernel, error) {
	return s.kernelSetsFor(ctx, AllScope)
}

// kernelSetsFor is kernelSets narrowed to the single host of sc, when set.
func (s *Store) kernelSetsFor(ctx context.Context, sc Scope) (map[string]*hostKernel, error) {
	type hinfo struct {
		reboot sql.NullBool
		virt   string
	}
	hosts := map[string]hinfo{}
	hr, err := queryAll(ctx, s.q(), `SELECT name, reboot_required, virt_container FROM hosts WHERE 1`+sc.hostEq("name"),
		func(r *sql.Rows, h *struct {
			name string
			hinfo
		}) error {
			return r.Scan(&h.name, &h.reboot, &h.virt)
		}, sc.with()...)
	if err != nil {
		return nil, err
	}
	for _, h := range hr {
		hosts[h.name] = h.hinfo
	}
	type row struct {
		host string
		KernelPkg
	}
	rows, err := queryAll(ctx, s.q(), `SELECT host,name,version,source_name,source_version FROM packages WHERE (`+kernelPkgWhere+`)`+sc.hostEq("host"),
		func(r *sql.Rows, p *row) error {
			return r.Scan(&p.host, &p.Name, &p.Version, &p.SourceName, &p.SourceVersion)
		}, sc.with()...)
	if err != nil {
		return nil, err
	}
	byHost := map[string][]KernelPkg{}
	for _, r := range rows {
		byHost[r.host] = append(byHost[r.host], r.KernelPkg)
	}
	out := map[string]*hostKernel{}
	for host, pkgs := range byHost {
		hi, ok := hosts[host]
		if !ok {
			continue
		}
		k := &hostKernel{}
		if slices.Contains(inventory.ContainerTypes, hi.virt) {
			k.inactive, k.container = ContainerKernelBuilds(pkgs), true
		} else {
			var reboot *bool
			if hi.reboot.Valid {
				reboot = &hi.reboot.Bool
			}
			if reboot != nil && !*reboot {
				k.inactive = InactiveKernelBuilds(pkgs, reboot)
			}
			k.pending = RebootPendingBuilds(pkgs, reboot)
		}
		k.m = map[[2]string]bool{}
		for key := range k.inactive {
			k.m[key] = true
		}
		for key := range k.pending {
			k.m[key] = true
		}
		if len(k.m) > 0 {
			out[host] = k
		}
	}
	// a container host without a kernel package still marks nothing: no entry needed
	return out, nil
}

// candidate reports whether a deb group is a kernel candidate of its host.
func candidate(ks map[string]*hostKernel, host, eco, gs, gv string) bool {
	if eco != EcoDeb {
		return false
	}
	k := ks[host]
	return k != nil && k.m[[2]string{gs, gv}]
}

// groupWhere is the filter of the host side on finding_groups g, with the
// parameters of FindingFilter.where (?1..?9; the severity filter is on the
// representative row, like the group filter of hostGroups).
func groupWhere(f FindingFilter, cve string) (string, []any) {
	_, args := f.where(true)
	w := ` WHERE (?1='' OR g.host=?1) AND (?2='' OR g.severity=?2)
 AND (?3='' OR g.attack_vector=?3 OR (?4=0 AND ?3='network' AND g.attack_vector='unknown'))
 AND (?5='' OR g.impact=?5 OR (?4=0 AND g.impact='unknown'))
 AND (?6=0 OR g.remote_unauth=1 OR (?4=0 AND g.attack_vector='unknown'))
 AND (?7='' OR g.vuln_id LIKE ?7 ESCAPE '\' OR g.title LIKE ?7 ESCAPE '\' OR g.binaries LIKE ?7 ESCAPE '\' OR (g.source_name<>'' AND g.source_name LIKE ?7 ESCAPE '\'))
 AND HOSTSSQL
 AND ` + hostScopeSQL("g.host", "?9") + `
 AND (?10='' OR g.vuln_id=?10)`
	if cve == "" {
		w = strings.Replace(w, "(?10='' OR g.vuln_id=?10)", "1", 1)
	} else {
		w = strings.Replace(w, "(?10='' OR g.vuln_id=?10)", "g.vuln_id=?10", 1)
	}
	w = strings.Replace(w, "HOSTSSQL", hostsSQL("g.host", f.Hosts != nil), 1)
	return w + searchCandidates("g", f.candQuery()), searchArgs(append(args, cve), f.candQuery())
}

// groupWhere adds the parking cutoff beyond the row and search argument slots.
func (f CombinedFilter) groupWhere() (string, []any) {
	where, args := groupWhere(f.FindingFilter, f.CVE)
	if f.parkCutoff != "" {
		args = rowArgs(args, 22, f.parkCutoff)
	}
	return where, args
}

const groupCols = `g.host,g.ecosystem,g.pkg,g.installed,g.path,g.vuln_id,g.severity,g.fixed_version,g.status,g.title,g.url,g.first_seen,g.last_seen,g.attack_vector,g.priv_required,g.user_interaction,g.impact,g.remote_unauth,g.source_name,g.source_version,g.binaries,g.kev`

// groupRow is a finding_groups row.
type groupRow struct {
	Finding
	bins string
	gs   string
	gv   string
}

func scanGroupRow(r *sql.Rows, g *groupRow) error {
	f := &g.Finding
	if err := r.Scan(&f.Host, &f.Ecosystem, &f.Pkg, &f.Installed, &f.Path, &f.VulnID, &f.Severity, &f.FixedVersion, &f.Status, &f.Title, &f.URL,
		&f.FirstSeen, &f.LastSeen, &f.AttackVector, &f.PrivRequired, &f.UserInteraction, &f.Impact, &f.RemoteUnauth, &f.SourceName, &f.SourceVersion, &g.bins, &f.KEV); err != nil {
		return err
	}
	g.gs, g.gv = f.SourceName, f.SourceVersion
	if f.SourceName == "" {
		g.gs, g.gv = f.Pkg, f.Installed
	}
	f.Binaries = strings.Split(g.bins, "\n")
	slices.Sort(f.Binaries)
	f.Binaries = slices.Compact(f.Binaries)
	return nil
}

// compactCap is how many groups a search may match for the one-pass path.
var compactCap = 20000

// compactRow is what the counts and the order of a group need.
type compactRow struct {
	rowid                  int64
	seen                   string
	k                      bucketKey
	sev, remote, imp       int
	host, pkg, vuln        string
	installed, eco, gs, gv string
	vrank                  int64  // the key of the sort "vex"
	status                 string // the key of the sort "status"
}

// parked: the group has no fix and was first seen before the parking cutoff (always 0 when parking is off).
type bucketKey struct{ tier, hasFix, isDeb, unkVec, unkImp, parked int }

// parkedSQL is the parked test on finding_groups g as a SQL expression ("0" when parking is off).
func parkedSQL(cutoff string) string {
	if cutoff == "" {
		return "0"
	}
	return `(g.fixed_version='' AND g.first_seen<?22)`
}

func tierName(rank int) string {
	if rank >= 0 && rank < len(Tiers) {
		return Tiers[rank]
	}
	return TierSoon
}

func (g *groupRow) tierRank() int {
	switch PriorityFix(g.Severity, g.AttackVector, g.PrivRequired, g.Impact, g.FixedVersion != "", g.KEV) {
	case TierNow:
		return 0
	case TierPlan:
		return 2
	case TierWatch:
		return 3
	}
	return 1
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func itoa(n int) string { return strconv.Itoa(n) }
