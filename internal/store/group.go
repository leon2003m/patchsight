package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"

	"patchsight/internal/inventory"
)

// The counting unit of host findings is one CVE per source build per host:
// (host, ecosystem, vuln_id, source_name, source_version). Trivy reports a
// kernel CVE once per binary package of the source package (image, modules,
// headers, tools, ...), so the table keeps one row per binary package (nothing
// is dropped) and every list and count groups them. A row without a source
// (language packages, rows of scans from before the source was stored) is its
// own group: (host, ecosystem, vuln_id, pkg, installed).
//
// groupedSQL is the same grouping in SQL, for the counts (status API, host
// list): the severity of a group is the highest of its rows, the fix is the
// one Trivy gives (the same for every binary of one source build).
//
// Findings with a current, unexpired not_affected assessment are not open and
// are left out; assessedGroupedSQL is the same grouping of only those. Both
// take nowStr() as ?1 (and other parameters of the caller after it).
const groupedSQL = groupedSelect + ` WHERE NOT ` + activeNotAffected1 + groupedTail

// The assessed side starts from the (few) current assessments and finds their
// findings through an index, instead of testing every findings row.
const assessedGroupedSQL = groupedSelect + ` JOIN (` + currentNotAffected1 + `) ON na_host=host AND na_vuln=vuln_id` + groupedTail

// hostKernelGroupSQLConst is hostKernelGroupSQL() as a constant (the kernel groups of a
// system container are not counted).
const hostKernelGroupSQLConst = `(COALESCE((SELECT virt_container FROM hosts WHERE name=host),'') IN ` + systemContainerSQL + ` AND SUM(CASE WHEN ` + noEffectPkgSQLConst + ` THEN 0 ELSE 1 END)=0)`

const groupedSelect = `SELECT host, ecosystem, vuln_id,
  gs, gv,
  MIN(CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END) AS sevrank,
  MAX(fixed_version) AS fixed
FROM findings`

const groupedTail = ` GROUP BY host, ecosystem, vuln_id, gs, gv HAVING NOT ` + hostKernelGroupSQLConst

type groupKey struct{ host, eco, id, src, ver string }

// Priority is the tier of the finding. A group of an installed kernel build
// that is not booted is "plan" (cleanup, not exposure); the CVEs are still
// listed and counted.
func (f Finding) Priority() string {
	if f.KernelInactive {
		return TierPlan
	}
	if f.ThirdPartyLowered {
		return TierPlan // third-party package, no fix, no KEV/EPSS: still listed with its label
	}
	if f.Vex != nil && f.Vex.Lowered {
		return TierPlan // maintainer VEX: lowest tier, still listed with its label
	}
	if f.Orphaned {
		return Priority(f.Severity, f.AttackVector, f.PrivRequired, f.Impact) // removal is the action
	}
	return PriorityFix(f.Severity, f.AttackVector, f.PrivRequired, f.Impact, f.FixedVersion != "", f.KEV)
}

// DisplayPkg is the package column of a grouped row: the source name when the
// group spans several binary packages (or the source differs from the binary),
// else the package.
func (f Finding) DisplayPkg() string {
	if f.SourceName != "" && (len(f.Binaries) > 1 || f.SourceName != f.Pkg) {
		return f.SourceName
	}
	return f.Pkg
}

// FixText is the fix column text of a kernel build that is not booted, else "".
func (f Finding) FixText() string {
	if f.KernelContainer {
		return ContainerKernelFixText
	}
	if f.KernelInactive {
		return KernelFixText
	}
	if f.KernelRebootPending {
		return KernelRebootFixText
	}
	if f.Orphaned {
		return OrphanedFixText
	}
	if f.ThirdParty {
		return ThirdPartyLabel(f.ThirdPartyOrigin)
	}
	return ""
}

// hostGroups loads the host findings matching f and folds them into groups.
// The severity and kernel filters apply to the group (its highest severity,
// its kernel mark), the other filters to the rows. Only one representative row
// per group is held in memory.
func (s *Store) hostGroups(ctx context.Context, f FindingFilter) ([]Finding, error) {
	sev, kernel, orphan, third := f.Severity, f.Kernel, f.Orphan, f.ThirdParty
	f.Severity = ""
	where, args := f.where(true)
	rows, err := s.q().QueryContext(ctx, `SELECT `+findingCols+` FROM findings`+where, args...) // #nosec G202 -- constant fragments, every value is bound
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	groups := map[groupKey]*Finding{}
	for rows.Next() {
		var r Finding
		if err := scanFinding(rows, &r); err != nil {
			return nil, err
		}
		k := groupKey{r.Host, r.Ecosystem, r.VulnID, r.SourceName, r.SourceVersion}
		if r.SourceName == "" {
			k.src, k.ver = r.Pkg, r.Installed
		}
		g := groups[k]
		if g == nil {
			r.Binaries = []string{r.Pkg}
			groups[k] = &r
			continue
		}
		g.Binaries = append(g.Binaries, r.Pkg)
		if rank := rankOf(severityRank, r.Severity); rank < rankOf(severityRank, g.Severity) ||
			(rank == rankOf(severityRank, g.Severity) && r.Pkg < g.Pkg) {
			r.Binaries = g.Binaries
			*g = r
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_ = rows.Close() // the pool has one connection: release it before the kernel queries
	if err := s.markGroupsKEV(ctx, groups); err != nil {
		return nil, err
	}
	cur, err := s.currentAssessments(ctx, f.scope)
	if err != nil {
		return nil, err
	}
	orph, err := s.orphanSets(ctx)
	if err != nil {
		return nil, err
	}
	tps, err := s.thirdSets(ctx)
	if err != nil {
		return nil, err
	}
	gl := make([]*Finding, 0, len(groups))
	for _, g := range groups {
		slices.Sort(g.Binaries)
		g.Binaries = slices.Compact(g.Binaries)
		g.Assessment = cur[[2]string{g.Host, g.VulnID}]
		g.ThirdPartyOrigin, g.ThirdParty = tps.thirdParty(g.Host, g.Ecosystem, g.Pkg, g.Installed, g.Binaries)
		gl = append(gl, g)
	}
	var risk map[string]bool
	if ids := s.thirdRiskIDs(gl); len(ids) > 0 {
		if risk, err = s.thirdHighRisk(ctx, ids); err != nil {
			return nil, err
		}
	}
	out := make([]Finding, 0, len(groups))
	inactive := map[string]map[[2]string]bool{}
	pending := map[string]map[[2]string]string{}
	containerHost := map[string]bool{}
	sysContainer := map[string]bool{}
	for _, g := range groups {
		slices.Sort(g.Binaries)
		g.Binaries = slices.Compact(g.Binaries)
		if g.Ecosystem == EcoDeb {
			m, ok := inactive[g.Host]
			if !ok {
				var virt string
				var rp map[[2]string]string
				if m, rp, virt, err = s.kernelStates(ctx, g.Host); err != nil {
					return nil, err
				}
				inactive[g.Host], pending[g.Host], containerHost[g.Host], sysContainer[g.Host] = m, rp, virt != "", IsSystemContainer(virt)
			}
			// The source build is only a candidate: one user-space binary
			// (linux-libc-dev, linux-tools-*, ...) keeps the group's normal tier.
			g.KernelInactive = m[kernelGroupKey(g.SourceName, g.SourceVersion, g.Pkg, g.Installed)]
			g.KernelInactive = g.KernelInactive && allBinaries(g.Binaries, IsContainerNoEffectPackage)
			g.KernelContainer = containerHost[g.Host] && g.KernelInactive
			if inHK := sysContainer[g.Host] && allBinaries(g.Binaries, IsHostKernelPackage); inHK != f.InHostKernel {
				continue // the kernel of a system container is the host's: listed apart, never in the normal lists
			}
			if newest, ok := pending[g.Host][kernelGroupKey(g.SourceName, g.SourceVersion, g.Pkg, g.Installed)]; ok {
				g.KernelRebootPending = RebootPending(g.FixedVersion, newest) && allBinaries(g.Binaries, IsContainerNoEffectPackage)
			}
		}
		if f.InHostKernel && g.Ecosystem != EcoDeb {
			continue
		}
		g.Orphaned = orph.orphaned(g.Host, g.Ecosystem, g.Pkg, g.Installed, g.Binaries)
		g.ThirdPartyLowered = s.thirdLowered(g, risk)
		if (third == ThirdOnly && !g.ThirdParty) || (third == ThirdNone && g.ThirdParty) ||
			(orphan == OrphanOnly && !g.Orphaned) || (orphan == OrphanNone && g.Orphaned) ||
			(sev != "" && g.Severity != sev) ||
			(kernel == KernelOnlyInactive && !g.KernelInactive) || (kernel == KernelOnlyActive && g.KernelInactive) ||
			(kernel == KernelOnlyReboot && !g.KernelRebootPending) {
			continue
		}
		out = append(out, *g)
	}
	return out, nil
}

// hostKernelPackages returns the kernel image packages of a host and its
// reboot flag (nil = unknown).
func (s *Store) hostKernelPackages(ctx context.Context, host string) ([]KernelPkg, *bool, error) {
	var reboot sql.NullBool
	if err := s.q().QueryRowContext(ctx, `SELECT reboot_required FROM hosts WHERE name=?`, host).Scan(&reboot); err != nil && err != sql.ErrNoRows {
		return nil, nil, err
	}
	var flag *bool
	if reboot.Valid {
		flag = &reboot.Bool
	}
	pkgs, err := queryAll(ctx, s.q(), `SELECT name,version,source_name,source_version FROM packages
 WHERE host=? AND (name LIKE 'linux-image-%' OR name LIKE 'proxmox-kernel-%' OR name LIKE 'pve-kernel-%'
   OR name LIKE 'linux-modules-%' OR name LIKE 'linux-headers-%' OR name LIKE 'linux-tools-%' OR name LIKE 'linux-cloud-tools-%'
   OR name LIKE 'linux-buildinfo-%' OR name LIKE 'linux-source-%' OR name LIKE 'proxmox-headers-%' OR name LIKE 'pve-headers-%')`,
		func(r *sql.Rows, p *KernelPkg) error {
			return r.Scan(&p.Name, &p.Version, &p.SourceName, &p.SourceVersion)
		}, host)
	return pkgs, flag, err
}

// inactiveKernels is the set of group keys of the host's kernel builds that
// are not booted (see InactiveKernelBuilds). Derived at read time, never
// stored, so a changed reboot flag takes effect at once.
func (s *Store) inactiveKernels(ctx context.Context, host string) (map[[2]string]bool, error) {
	m, _, err := s.inactiveKernelsVirt(ctx, host)
	return m, err
}

// inactiveKernelsVirt is inactiveKernels plus the container type of the host
// ("" = not known to be a container). On a container host every kernel package
// is in the set, whatever the reboot flag says: the booted kernel is the
// hypervisor's. Only a positive container report does this.
func (s *Store) inactiveKernelsVirt(ctx context.Context, host string) (map[[2]string]bool, string, error) {
	m, _, virt, err := s.kernelStates(ctx, host)
	return m, virt, err
}

// kernelStates is inactiveKernelsVirt plus the builds waiting for a reboot
// (RebootPendingBuilds, only on a non-container host with a pending reboot).
func (s *Store) kernelStates(ctx context.Context, host string) (inactive map[[2]string]bool, pending map[[2]string]string, virt string, err error) {
	virt, err = s.hostContainer(ctx, host)
	if err != nil {
		return nil, nil, "", err
	}
	pkgs, reboot, err := s.hostKernelPackages(ctx, host)
	if err != nil {
		return nil, nil, "", err
	}
	if virt != "" {
		return ContainerKernelBuilds(pkgs), nil, virt, nil
	}
	if reboot == nil {
		return nil, nil, "", nil
	}
	if *reboot {
		return nil, RebootPendingBuilds(pkgs, reboot), "", nil
	}
	return InactiveKernelBuilds(pkgs, reboot), nil, "", nil
}

// hostContainer is the container type the host reported ("" = none or unknown).
// Only a value of inventory.ContainerTypes counts.
func (s *Store) hostContainer(ctx context.Context, host string) (string, error) {
	var v string
	if err := s.q().QueryRowContext(ctx, `SELECT virt_container FROM hosts WHERE name=?`, host).Scan(&v); err != nil && err != sql.ErrNoRows {
		return "", err
	}
	if !slices.Contains(inventory.ContainerTypes, v) {
		return "", nil
	}
	return v, nil
}

// HostContainerScoped is the container type of a host in sc ("" = not a
// container, not known to be one, or outside the scope).
func (s *Store) HostContainerScoped(ctx context.Context, sc Scope, host string) (string, error) {
	if ok, err := s.hostVisible(ctx, sc, host); err != nil || !ok {
		return "", err
	}
	return s.hostContainer(ctx, host)
}

// HostVirtContainers returns the container type of those of the given hosts that
// are containers (other hosts are absent). The caller has already checked that
// the hosts are visible to its scope. One query.
func (s *Store) HostVirtContainers(ctx context.Context, hosts []string) (map[string]string, error) {
	out := map[string]string{}
	if len(hosts) == 0 {
		return out, nil
	}
	b, _ := json.Marshal(hosts) // []string always marshals
	rows, err := s.q().QueryContext(ctx, `SELECT name, virt_container FROM hosts WHERE name IN (SELECT value FROM json_each(?1))`, string(b))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name, v string
		if err := rows.Scan(&name, &v); err != nil {
			return nil, err
		}
		if slices.Contains(inventory.ContainerTypes, v) {
			out[name] = v
		}
	}
	return out, rows.Err()
}

// ContainerHostCount is the number of hosts reported as containers (diagnostics).
func (s *Store) ContainerHostCount(ctx context.Context) (int, error) {
	var n int
	err := s.q().QueryRowContext(ctx, `SELECT COUNT(*) FROM hosts WHERE virt_container NOT IN ('', 'none')`).Scan(&n)
	return n, err
}

// HostKernelBuilds returns the installed kernel builds of a host with their
// booted state and the number of grouped CVEs ("N CVEs, M fixed in a newer
// build": a fix version is only given for a newer build).
func (s *Store) HostKernelBuilds(ctx context.Context, host string) ([]KernelBuild, error) {
	return s.hostKernelBuilds(ctx, host)
}

// HostKernelBuildsScoped is HostKernelBuilds for a host in sc; a host outside
// the scope has none (nil).
func (s *Store) HostKernelBuildsScoped(ctx context.Context, sc Scope, host string) ([]KernelBuild, error) {
	if ok, err := s.hostVisible(ctx, sc, host); err != nil || !ok {
		return nil, err
	}
	return s.hostKernelBuilds(ctx, host)
}

func (s *Store) hostKernelBuilds(ctx context.Context, host string) ([]KernelBuild, error) {
	pkgs, reboot, err := s.hostKernelPackages(ctx, host)
	if err != nil {
		return nil, err
	}
	builds := KernelBuilds(pkgs, reboot)
	if len(builds) == 0 {
		return nil, nil
	}
	virt, err := s.hostContainer(ctx, host)
	if err != nil {
		return nil, err
	}
	if virt != "" {
		for i := range builds {
			builds[i].State = KernelContainer
		}
	}
	type counts struct{ n, fixed int }
	byKey := map[[2]string]counts{}
	rows, err := s.q().QueryContext(ctx, `SELECT gs, gv, COUNT(*), COALESCE(SUM(fixed<>''),0) FROM (`+groupedSQL+`) WHERE host=?2 AND ecosystem='deb' GROUP BY gs, gv`, s.nowStr(), host)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var k [2]string
		var c counts
		if err := rows.Scan(&k[0], &k[1], &c.n, &c.fixed); err != nil {
			return nil, err
		}
		byKey[k] = c
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i, b := range builds {
		c := byKey[[2]string{b.SourceName, b.SourceVersion}]
		if c == (counts{}) { // findings of a scan from before the source was stored: grouped by package
			c = byKey[[2]string{b.Image, b.Version}]
		}
		builds[i].CVEs, builds[i].Fixed = c.n, c.fixed
	}
	return builds, nil
}

// groupCounts are the open grouped findings of one host: per severity rank
// (0 critical .. 4 unrated) the number of groups and how many have no fix.
type groupCounts [5]struct{ n, nofix, parked int }

// parked (park.go) is always a part of nofix and of n.

// hostGroupCounts counts the open grouped findings (groupedSQL) of the hosts in
// sc: all groups from the summary table, minus the groups with a current
// not_affected assessment (found from the few assessments).
func (s *Store) hostGroupCounts(ctx context.Context, sc Scope) (map[string]*groupCounts, error) {
	out := map[string]*groupCounts{}
	apply := func(q string, sign int, args ...any) error {
		rows, err := s.q().QueryContext(ctx, q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var h string
			var rank, n, nofix int
			if err := rows.Scan(&h, &rank, &n, &nofix); err != nil {
				return err
			}
			c := out[h]
			if c == nil {
				c = &groupCounts{}
				out[h] = c
			}
			c[rank].n += sign * n
			c[rank].nofix += sign * nofix
		}
		return rows.Err()
	}
	if err := apply(`SELECT host, sevrank, SUM(n), SUM(CASE WHEN maxfix=0 THEN n ELSE 0 END) FROM finding_group_counts WHERE `+sc.cond("host", "?1")+` GROUP BY host, sevrank`, 1, sc.with(sc.json())...); err != nil {
		return nil, err
	}
	if err := apply(`SELECT host, sevrank, COUNT(*), COALESCE(SUM(fixed=''),0) FROM (`+assessedGroupedSQL+`) WHERE `+sc.cond("host", "?2")+` GROUP BY host, sevrank`, -1, sc.with(s.nowStr(), sc.json())...); err != nil {
		return nil, err
	}
	if cutoff := s.parkCutoff(); cutoff != "" {
		// the parked groups: no fix by the fix=none definition (the representative row) and in
		// no binary of the group (so they are part of nofix), first seen before the cutoff; groups assessed not affected are not open
		rows, err := s.q().QueryContext(ctx, `SELECT g.host, g.sevrank, COUNT(*) FROM finding_groups g
 WHERE g.fixed_version='' AND g.maxfix=0 AND g.first_seen<?1 AND `+sc.cond("g.host", "?3")+`
 AND NOT EXISTS (SELECT 1 FROM assessments a WHERE a.host=g.host AND a.image='' AND a.vuln_id=g.vuln_id AND a.state='not_affected' AND a.expires_at>?2
  AND a.id=(SELECT MAX(x.id) FROM assessments x WHERE x.host=a.host AND x.image=a.image AND x.vuln_id=a.vuln_id))
 GROUP BY g.host, g.sevrank`, sc.with(cutoff, s.nowStr(), sc.json())...) // #nosec G202 -- constant fragments, every value is bound
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var h string
			var rank, n int
			if err := rows.Scan(&h, &rank, &n); err != nil {
				return nil, err
			}
			if c := out[h]; c != nil {
				c[rank].parked += n
			}
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
		_ = rows.Close()
	}
	for h, c := range out { // a host whose groups are all assessed has no open group
		if *c == (groupCounts{}) {
			delete(out, h)
		}
	}
	return out, nil
}

// groupedCount returns, per host, the number of grouped findings, the number
// of critical and high ones and the number without a fix.
func (c *groupCounts) summary() (c4 [4]int) {
	if c == nil {
		return
	}
	for _, x := range c {
		c4[0] += x.n
		c4[3] += x.nofix
	}
	c4[1], c4[2] = c[0].n, c[1].n
	return
}

// parkedSummary returns the parked groups of the host: all, critical, high.
func (c *groupCounts) parkedSummary() (total, critical, high int) {
	if c == nil {
		return
	}
	for _, x := range c {
		total += x.parked
	}
	return total, c[0].parked, c[1].parked
}

// allBinaries reports whether every binary of a group satisfies is.
func allBinaries(bins []string, is func(string) bool) bool {
	for _, b := range bins {
		if !is(b) {
			return false
		}
	}
	return len(bins) > 0
}

// markGroupsKEV sets KEV on the groups whose CVE is on the CISA catalogue (the
// tier "watch" needs it; the stored group rows carry the flag themselves).
func (s *Store) markGroupsKEV(ctx context.Context, groups map[groupKey]*Finding) error {
	seen := map[string]bool{}
	for _, g := range groups {
		if g.FixedVersion == "" {
			seen[g.VulnID] = true // only a group without a fix needs the flag
		}
	}
	if len(seen) == 0 {
		return nil
	}
	ids := make([]string, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	kev, err := s.KEVOf(ctx, ids)
	if err != nil {
		return err
	}
	for _, g := range groups {
		_, g.KEV = kev[g.VulnID]
	}
	return nil
}
