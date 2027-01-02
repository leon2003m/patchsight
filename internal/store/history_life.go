package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"time"
)

// histScanInput is the "new" side of a host scan for the history hook.
type histScanInput struct {
	// Host is the host name; HostID its hist_hosts id (0 = the host has no
	// hist_hosts row, e.g. a scan of a host that never was in a snapshot).
	Host   string
	HostID int64
	// At is the scan time (unix seconds).
	At int64
	// Findings are the findings the scan delivered, as passed to SaveScan (not
	// filtered by ecosystem or normalised: the hook applies the same rules as
	// saveScan, i.e. defaults, no github-repo, no non-OS unless ReplaceLang).
	Findings []Finding
	// ReplaceLang: the scan replaced the Python/npm findings too. When false, a
	// life of a non-OS ecosystem must not be closed.
	ReplaceLang bool
	// Limits are the scan limits (Limit*); with a limit nothing may be closed.
	Limits []string
}

// Close reasons of finding_life.reason.
const (
	lifeFixed    = 1 // a package change of the source exists since the previous good scan
	lifeRemoved  = 2 // the package was removed
	lifeDBChange = 3 // same installed version, the advisory changed (not a remediation)
	lifeHostGone = 4 // written by the sweeper only
)

// Flags of finding_life.flags.
const (
	lifeFlagBackfilled = 1
	lifeFlagReopened   = 2
	lifeFlagFixApprox  = 4
	// lifeFlagFixInferred: fix_at is the time PatchSight inferred the fix from the apt candidates
	// (inferfix.go), not a scan that showed it. A scanner fix clears the flag and moves fix_at.
	lifeFlagFixInferred = 8
)

// lifeReopenWindow: a life closed less than this ago and seen again is flagged reopened.
const lifeReopenWindow = 7 * 24 * 3600

// lifeKey is the grain of a life: finding_groups without the source version.
type lifeKey struct{ eco, vuln, gs string }

// lifeRow is one group of the findings as the lifecycle sees it, or one open
// finding_life row (ID set).
type lifeRow struct {
	ID                int64
	Eco, Vuln, GS     string
	Pkg, Installed    string
	SevRank, TierRank int
	TierAt            int64
	FixedVersion      string
	HasFix            bool
	FixAt             sql.NullInt64
	Flags             int
	OpenedAt          int64 // backfill only
	// userSpace: some binary of the group is not a kernel-source package (IsHostKernelPackage).
	userSpace bool
}

func (r *lifeRow) key() lifeKey { return lifeKey{r.Eco, r.Vuln, r.GS} }

// histOnScan is the history hook of saveScan (docs/HISTORY-DESIGN.md 2.2): host
// finding lives.
//
// Called exactly once, inside the saveScan transaction, after the findings were
// written and before the groups are refreshed. The old side is the open
// finding_life rows of the host, read by the hook itself. Returns at once when
// history is disabled; an unchanged rescan writes no row.
//
// The new side is in.Findings grouped like finding_groups (histGroupFindings);
// only the ecosystems the scan replaced are synced. Closes need proof: nothing is closed for an
// ecosystem the scan did not replace, nor at all when the scan has a limit.
func (s *Store) histOnScan(ctx context.Context, tx *sql.Tx, in histScanInput) error {
	if !s.hist.Enabled || in.HostID == 0 {
		return nil
	}
	var gone sql.NullInt64
	var okAt int64
	if err := tx.QueryRowContext(ctx, `SELECT gone_at, scan_ok_at FROM hist_hosts WHERE id=?`, in.HostID).Scan(&gone, &okAt); err != nil {
		return err
	}
	if gone.Valid { // the sweeper owns the lives of a gone host
		return nil
	}
	if err := s.histLazyBackfill(ctx, tx, in.HostID, in.Host, in.At); err != nil {
		return err
	}
	prev, err := histPrevScan(ctx, tx, in.Host, okAt)
	if err != nil {
		return err
	}
	hard, lang := false, in.ReplaceLang
	for _, l := range in.Limits {
		if l == LimitLangTruncated {
			lang = false
		} else {
			hard = true
		}
	}
	canClose := func(eco string) bool {
		switch {
		case hard || eco == EcoGitHubRepo:
			return false
		case eco == EcoOS:
			return true
		}
		return lang
	}
	replaced := func(eco string) bool {
		return eco != EcoGitHubRepo && eco != EcoNVDCPE && (eco == EcoOS || in.ReplaceLang)
	}
	if err := histMarkKEV(ctx, tx, in.Findings); err != nil {
		return err
	}
	cur := histGroupFindings(in.Findings, replaced)
	var virt string
	if err := tx.QueryRowContext(ctx, `SELECT virt_container FROM hosts WHERE name=?`, in.Host).Scan(&virt); err != nil && err != sql.ErrNoRows {
		return err
	}
	if IsSystemContainer(virt) { // the kernel groups of a system container are not counted (finding_groups leaves them out)
		cur = slices.DeleteFunc(cur, func(r lifeRow) bool { return r.Eco == EcoOS && !r.userSpace })
	}
	if err := s.histSyncLives(ctx, tx, in.HostID, "", cur, replaced, in.At, prev, canClose); err != nil {
		return err
	}
	// A scan that judged (no limit) is the "good scan" the next closes refer to.
	if !hard && okAt != in.At {
		if _, err := tx.ExecContext(ctx, `UPDATE hist_hosts SET scan_ok_at=? WHERE id=?`, in.At, in.HostID); err != nil {
			return err
		}
	}
	if !hard {
		if _, err := tx.ExecContext(ctx, `UPDATE hist_hosts SET first_scan_at=? WHERE id=? AND first_scan_at IS NULL`, in.At, in.HostID); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `UPDATE host_events SET until_at=? WHERE host_id=? AND kind='gap_scan' AND until_at IS NULL`, in.At, in.HostID)
	return err
}

// histOnScanFailure is the history hook of SaveScanFailure: it opens a gap_scan
// event for the host. Called exactly once, inside the failure transaction. A
// failed scan closes nothing; the next good scan closes the event.
func (s *Store) histOnScanFailure(ctx context.Context, tx *sql.Tx, host string, at int64, msg string) error {
	if !s.hist.Enabled {
		return nil
	}
	id, err := histHostID(ctx, tx, host)
	if err != nil || id == 0 {
		return err
	}
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM host_events WHERE host_id=? AND kind='gap_scan' AND until_at IS NULL`, id).Scan(&n); err != nil || n > 0 {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO host_events(host_id, at, kind, a) VALUES (?,?,'gap_scan',?)`, id, at, msg)
	return err
}

// histOnAdvisory is the history hook of SaveAdvisoryMatches: it syncs the lives
// of the github-repo findings of every host that has such findings or lives.
// Called once, inside the transaction, after the findings were written and
// before the groups are refreshed. A replaced advisory result is the proof (the
// matcher only replaces hosts whose inventory is known).
func (s *Store) histOnAdvisory(ctx context.Context, tx *sql.Tx, touched []string) error {
	return s.histOnMatcher(ctx, tx, EcoGitHubRepo, touched)
}

// histOnMatcher is histOnAdvisory for the findings of one matcher ecosystem.
func (s *Store) histOnMatcher(ctx context.Context, tx *sql.Tx, eco string, touched []string) error {
	if !s.hist.Enabled {
		return nil
	}
	type hn struct {
		id   int64
		name string
		ok   int64
	}
	hosts, err := queryAllTx(ctx, tx, `SELECT d.id, d.name, d.scan_ok_at FROM hist_hosts d WHERE d.gone_at IS NULL AND d.name IN (SELECT value FROM json_each(?2)) AND (
 EXISTS (SELECT 1 FROM findings WHERE host=d.name AND ecosystem=?1)
 OR EXISTS (SELECT 1 FROM finding_life WHERE host_id=d.id AND ecosystem=?1 AND closed_at IS NULL))`,
		func(r *sql.Rows, h *hn) error { return r.Scan(&h.id, &h.name, &h.ok) }, eco, hostsJSON(touched))
	if err != nil {
		return err
	}
	at := s.histNow()
	for _, h := range hosts {
		if err := s.histLazyBackfill(ctx, tx, h.id, h.name, at); err != nil {
			return err
		}
		prev, err := histPrevScan(ctx, tx, h.name, h.ok)
		if err != nil {
			return err
		}
		cur, err := queryAllTx(ctx, tx, histLifeGroupsSQL, scanLifeGroup, h.name, eco)
		if err != nil {
			return err
		}
		all := func(string) bool { return true }
		if err := s.histSyncLives(ctx, tx, h.id, eco, cur, all, at, prev, all); err != nil {
			return err
		}
	}
	return nil
}

// histPrevScan is the time of the previous good scan of a host: hist_hosts
// scan_ok_at, or for a host that history has not seen scan yet the last_ok_at of
// scan_state (still the previous scan while the hook runs).
func histPrevScan(ctx context.Context, tx *sql.Tx, host string, okAt int64) (int64, error) {
	if okAt > 0 {
		return okAt, nil
	}
	var ts string
	err := tx.QueryRowContext(ctx, `SELECT last_ok_at FROM scan_state WHERE host=?`, host).Scan(&ts)
	if errors.Is(err, sql.ErrNoRows) || ts == "" {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	t, perr := time.Parse(time.RFC3339Nano, ts)
	if perr != nil {
		// Best effort on purpose: an unreadable last-ok time means "unknown" (0), as for a host without one.
		softErr("hist-last-ok", "stored last_ok_at is unreadable; treated as unknown", perr, "host", host)
		return 0, nil
	}
	return t.Unix(), nil
}

// histLifeGroupsSQL groups the findings of a host like refreshFindingGroups but
// without the source version: one row per (ecosystem, CVE, source package) with
// the representative row (worst severity, then smallest package name).
// ?1 host, ?2 ecosystem (” = every ecosystem but github-repo).
var histLifeGroupsSQL = `SELECT ecosystem, vuln_id, gs, pkg, installed, sr, tr, fixed_version, mf FROM (
SELECT ecosystem, vuln_id, gs, pkg, installed, sr, tr, fixed_version, SUM(fixed_version<>'')>0 AS mf, MIN(CAST(sr AS TEXT)||pkg) AS rk
 FROM (SELECT ecosystem, vuln_id, gs, pkg, installed, fixed_version, ` + sevRankSQL("severity") + ` AS sr, ` + tierRankSQLWith("", "EXISTS(SELECT 1 FROM kev WHERE cve=vuln_id)") + ` AS tr
   FROM findings WHERE host=?1 AND CASE WHEN ?2='' THEN ecosystem<>'github-repo' ELSE ecosystem=?2 END)
 GROUP BY ecosystem, vuln_id, gs)`

func scanLifeGroup(r *sql.Rows, g *lifeRow) error {
	return r.Scan(&g.Eco, &g.Vuln, &g.GS, &g.Pkg, &g.Installed, &g.SevRank, &g.TierRank, &g.FixedVersion, &g.HasFix)
}

func histSevRank(sev string) int {
	switch sev {
	case "CRITICAL":
		return 0
	case "HIGH":
		return 1
	case "MEDIUM":
		return 2
	case "LOW":
		return 3
	}
	return 4
}

// histGroupFindings groups the raw findings of a scan like saveScan stores them
// (ecosystem defaults to os, github-repo skipped, ecosystems the scan did not
// replace skipped) and like refreshFindingGroups groups them, without the source
// version: one lifeRow per (ecosystem, CVE, source package) with the
// representative row (worst severity, then smallest package name).
func histGroupFindings(fs []Finding, replaced func(eco string) bool) []lifeRow {
	idx := make(map[lifeKey]int, len(fs))
	var out []lifeRow
	for _, f := range fs {
		if f.Ecosystem == "" {
			f.Ecosystem = EcoOS
		}
		if f.Ecosystem == EcoGitHubRepo || f.Ecosystem == EcoNVDCPE || !replaced(f.Ecosystem) {
			continue
		}
		gs := f.SourceName
		if gs == "" {
			gs = f.Pkg
		}
		f = f.withDefaults()
		sr := histSevRank(f.Severity)
		k := lifeKey{f.Ecosystem, f.VulnID, gs}
		i, ok := idx[k]
		if !ok {
			idx[k] = len(out)
			out = append(out, lifeRow{Eco: f.Ecosystem, Vuln: f.VulnID, GS: gs, Pkg: f.Pkg, Installed: f.Installed, SevRank: sr,
				TierRank: TierRank(PriorityFix(f.Severity, f.AttackVector, f.PrivRequired, f.Impact, f.FixedVersion != "", f.KEV)), FixedVersion: f.FixedVersion, HasFix: f.FixedVersion != "", userSpace: !IsHostKernelPackage(f.Pkg)})
			continue
		}
		g := &out[i]
		g.HasFix = g.HasFix || f.FixedVersion != ""
		g.userSpace = g.userSpace || !IsHostKernelPackage(f.Pkg)
		if sr < g.SevRank || sr == g.SevRank && f.Pkg < g.Pkg {
			g.Pkg, g.Installed, g.SevRank, g.FixedVersion = f.Pkg, f.Installed, sr, f.FixedVersion
			g.TierRank = TierRank(PriorityFix(f.Severity, f.AttackVector, f.PrivRequired, f.Impact, f.FixedVersion != "", f.KEV))
		}
	}
	return out
}

const histLifeCols = `id, ecosystem, vuln_id, gs, pkg, installed, sevrank, tier_rank, tier_at, fixed_version, fix_at, flags`

// histSyncLives brings the open lives of a host (of one ecosystem, or all but
// github-repo when eco is "") in line with its current groups cur. Only lives
// whose ecosystem is inScope are looked at; prev is the previous good scan, at
// the scan time. canClose says per ecosystem whether a missing group may be
// closed.
func (s *Store) histSyncLives(ctx context.Context, tx *sql.Tx, hostID int64, eco string, cur []lifeRow, inScope func(eco string) bool, at, prev int64, canClose func(eco string) bool) error {
	const oq = `SELECT ` + histLifeCols + ` FROM finding_life WHERE host_id=?1 AND closed_at IS NULL AND
 CASE WHEN ?2='' THEN ecosystem<>'github-repo' ELSE ecosystem=?2 END`
	all, err := queryAllTx(ctx, tx, oq, func(r *sql.Rows, l *lifeRow) error {
		return r.Scan(&l.ID, &l.Eco, &l.Vuln, &l.GS, &l.Pkg, &l.Installed, &l.SevRank, &l.TierRank, &l.TierAt, &l.FixedVersion, &l.FixAt, &l.Flags)
	}, hostID, eco)
	if err != nil {
		return err
	}
	open := all[:0]
	for _, l := range all {
		if inScope(l.Eco) {
			open = append(open, l)
		}
	}
	old := make(map[lifeKey]*lifeRow, len(open))
	for i := range open {
		old[open[i].key()] = &open[i]
	}
	var fresh, gone []*lifeRow
	seen := make(map[lifeKey]bool, len(cur))
	for i := range cur {
		g := &cur[i]
		k := g.key()
		seen[k] = true
		o := old[k]
		if o == nil {
			fresh = append(fresh, g)
			continue
		}
		fixAt := o.FixAt
		flags := o.Flags
		if g.HasFix && flags&lifeFlagFixInferred != 0 { // the scanner confirms the inferred fix
			fixAt, flags = sql.NullInt64{Int64: at, Valid: true}, flags&^lifeFlagFixInferred
		} else if !fixAt.Valid && g.HasFix {
			fixAt = sql.NullInt64{Int64: at, Valid: true}
		}
		tierAt := o.TierAt
		if g.TierRank != o.TierRank {
			tierAt = at
		}
		if g.SevRank == o.SevRank && g.TierRank == o.TierRank && g.Installed == o.Installed && g.Pkg == o.Pkg &&
			g.FixedVersion == o.FixedVersion && fixAt == o.FixAt && flags == o.Flags {
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE finding_life SET pkg=?, installed=?, sevrank=?, tier_rank=?, tier_at=?, fixed_version=?, fix_at=?, flags=? WHERE id=?`,
			g.Pkg, g.Installed, g.SevRank, g.TierRank, tierAt, g.FixedVersion, fixAt, flags, o.ID); err != nil {
			return err
		}
	}
	for i := range open {
		if !seen[open[i].key()] && canClose(open[i].Eco) {
			gone = append(gone, &open[i])
		}
	}
	if len(fresh) == 0 && len(gone) == 0 {
		return nil
	}
	// opened and fixed count one per (host, CVE), not per finding row: the counters
	// move by the change of the episode counts of the touched CVEs.
	vulns := make([]string, 0, len(fresh)+len(gone))
	for _, g := range fresh {
		vulns = append(vulns, g.Vuln)
	}
	for _, g := range gone {
		vulns = append(vulns, g.Vuln)
	}
	return histEpisodeDelta(ctx, tx, hostID, vulns, func() error {
		if len(fresh) > 0 {
			if err := s.histOpenLives(ctx, tx, hostID, fresh, at, prev); err != nil {
				return err
			}
		}
		if len(gone) > 0 {
			return s.histCloseLives(ctx, tx, hostID, gone, at, prev)
		}
		return nil
	})
}

// histChange is the part of a pkg_changes row the lifecycle needs.
type histChange struct {
	ID                     int64
	Kind, Name, Source     string
	Old, New               string
	ObservedAt, WindowFrom int64
	WindowTo               int64
	ExactAt                sql.NullInt64
	ApprovalID             int64
}

func (c *histChange) start() int64 {
	if c.ExactAt.Valid {
		return c.ExactAt.Int64
	}
	return c.WindowFrom
}

func (c *histChange) end() int64 {
	if c.ExactAt.Valid {
		return c.ExactAt.Int64
	}
	return c.WindowTo
}

const histChangeCols = `id, kind, name, source_name, old_version, new_version, observed_at, window_from, window_to, exact_at, approval_id`

func scanHistChange(r *sql.Rows, c *histChange) error {
	return r.Scan(&c.ID, &c.Kind, &c.Name, &c.Source, &c.Old, &c.New, &c.ObservedAt, &c.WindowFrom, &c.WindowTo, &c.ExactAt, &c.ApprovalID)
}

// PackageKindOfEcosystem is the package kind that a finding or life of the ecosystem belongs to, for
// links to the package pages: "os" for vendor-repository findings (nvd-cpe), "" for an application
// advisory (github-repo, no package), else the ecosystem itself.
func PackageKindOfEcosystem(eco string) string { return histKind(eco) }

// histKind is the pkg_changes kind of an ecosystem ("" = none).
func histKind(eco string) string {
	switch eco {
	case EcoGitHubRepo:
		return ""
	case EcoNVDCPE: // an OS package: its installs and upgrades are recorded as os
		return EcoOS
	}
	return eco
}

// histOpenLives inserts the lives of the new groups.
func (s *Store) histOpenLives(ctx context.Context, tx *sql.Tx, hostID int64, fresh []*lifeRow, at, prev int64) error {
	// Lives of the same key closed lately: the finding came back, unless it only
	// moved between the scan and NVD by CPE (moved): then the CVE stayed open on
	// the package under the other source and nothing is reopened.
	type rc struct {
		k      lifeKey
		fix    sql.NullInt64
		tier   int
		tierAt int64
		moved  bool
	}
	rcs, err := queryAllTx(ctx, tx, `SELECT ecosystem, vuln_id, gs, fix_at, tier_rank, tier_at, EXISTS (SELECT 1 FROM finding_life o
 WHERE o.host_id=l.host_id AND o.vuln_id=l.vuln_id AND o.closed_at IS NULL AND o.opened_at<=l.closed_at
  AND o.ecosystem=CASE l.ecosystem WHEN ?3 THEN ?4 WHEN ?4 THEN ?3 END AND (o.gs=l.gs OR o.pkg=l.pkg))
 FROM finding_life l WHERE host_id=?1 AND closed_at>=?2 ORDER BY closed_at`,
		func(r *sql.Rows, v *rc) error {
			return r.Scan(&v.k.eco, &v.k.vuln, &v.k.gs, &v.fix, &v.tier, &v.tierAt, &v.moved)
		},
		hostID, at-lifeReopenWindow, EcoOS, EcoNVDCPE)
	if err != nil {
		return err
	}
	recent := make(map[lifeKey]rc, len(rcs))
	for _, v := range rcs {
		recent[v.k] = v
	}
	// When the installed version arrived: the latest change to it (one read per
	// host), bounded to the packages and sources the new groups name (the log of a
	// host is kept forever).
	names := make([]string, 0, 2*len(fresh))
	for _, g := range fresh {
		names = append(names, g.Pkg, g.GS)
	}
	var chs []histChange
	if len(names) > 0 {
		var err error
		chs, err = queryAllTx(ctx, tx, histOpenChangesSQL, scanHistChange, hostID, hostsJSON(names))
		if err != nil {
			return err
		}
	}
	type pk struct{ kind, name, ver string }
	byName := make(map[pk]*histChange, len(chs))
	bySrc := make(map[pk]*histChange)
	for i := range chs {
		c := &chs[i]
		byName[pk{c.Kind, c.Name, c.New}] = c
		if c.Source != "" {
			bySrc[pk{c.Kind, c.Source, c.New}] = c
		}
	}
	ins, err := tx.PrepareContext(ctx, `INSERT INTO finding_life(host_id, ecosystem, vuln_id, gs, pkg, installed, sevrank, tier_rank, tier_at, fixed_version,
 fix_at, opened_at, opened_after, present_since, flags) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer func() { _ = ins.Close() }()
	var movable []int64 // new lives that may take over the clock of the other source
	for _, g := range fresh {
		var fix sql.NullInt64
		if g.HasFix {
			fix = sql.NullInt64{Int64: at, Valid: true}
		}
		var flags int
		tierAt := at
		if f, ok := recent[g.key()]; ok {
			// the SLA clock goes on (sla_at is the later of fix_at and tier_at); a tier change restarts it
			if f.tier == g.TierRank {
				tierAt = f.tierAt
			}
			if !f.moved {
				flags |= lifeFlagReopened
			}
			if f.fix.Valid {
				fix = f.fix
			}
		}
		var since int64
		if len(chs) > 0 {
			kind := histKind(g.Eco)
			c := byName[pk{kind, g.Pkg, g.Installed}]
			if c == nil {
				c = bySrc[pk{kind, g.GS, g.Installed}]
			}
			if c != nil {
				since = c.start()
			}
		}
		res, err := ins.ExecContext(ctx, hostID, g.Eco, g.Vuln, g.GS, g.Pkg, g.Installed, g.SevRank, g.TierRank, tierAt, g.FixedVersion,
			fix, at, prev, since, flags)
		if err != nil {
			return err
		}
		if g.Eco == EcoOS || g.Eco == EcoNVDCPE {
			id, err := res.LastInsertId()
			if err != nil {
				return err
			}
			movable = append(movable, id)
		}
	}
	return histCarryClock(ctx, tx, hostID, histClockToNewSQL, movable)
}

// A CVE that the scan and NVD by CPE (os and nvd-cpe) report for one package is one open finding
// for the SLA clock, although each source has its own life. When it moves from one to the other, the
// life of the new source takes over the clock of the other one: the earlier fix_at and tier_at
// (sla_at is their maximum, so both), whatever tier the new source gives it. Nothing is taken over
// from a life without a fix_at. ?1 is a life, ?2 os, ?3 nvd-cpe, ?4 lifeFlagFixApprox, which stays
// with its fix_at. ?5 lifeFlagFixInferred is never copied, and the receiving life loses it: with it, a
// scan that confirms the fix would move fix_at later and a withdrawn inference would drop it.
const (
	histClockSet = ` SET fix_at=MIN(COALESCE(s.fix_at, o.fix_at), o.fix_at), tier_at=MIN(s.tier_at, o.tier_at),
 flags=CASE WHEN s.fix_at IS NULL OR o.fix_at<s.fix_at THEN (s.flags & ~(?4|?5)) | (o.flags & ?4) ELSE s.flags & ~?5 END`
	histOtherSource = ` s.closed_at IS NULL AND s.ecosystem=CASE o.ecosystem WHEN ?2 THEN ?3 WHEN ?3 THEN ?2 END`
	// histClockToNewSQL: ?1 is a new life; the open lives of the other source give it their clock.
	histClockToNewSQL = `UPDATE finding_life AS s` + histClockSet + `
 FROM (SELECT b.id AS id, MIN(a.fix_at) AS fix_at, MIN(a.tier_at) AS tier_at, MAX(a.flags & ?4) AS flags
  FROM finding_life b JOIN finding_life a ON a.host_id=b.host_id AND a.vuln_id=b.vuln_id AND a.closed_at IS NULL AND a.fix_at IS NOT NULL
   AND a.ecosystem=CASE b.ecosystem WHEN ?2 THEN ?3 WHEN ?3 THEN ?2 END AND (a.gs=b.gs OR a.pkg=b.pkg)
  WHERE b.id=?1 GROUP BY b.id) AS o
 WHERE s.id=o.id`
	// histClockToOtherSQL: ?1 is a life that closes; it gives its clock to the open lives of the other source.
	histClockToOtherSQL = `UPDATE finding_life AS s` + histClockSet + `
 FROM finding_life AS o
 WHERE o.id=?1 AND o.fix_at IS NOT NULL AND s.host_id=o.host_id AND s.vuln_id=o.vuln_id AND (s.gs=o.gs OR s.pkg=o.pkg) AND` + histOtherSource + `
`
)

// histCarryClock runs one of the two statements above for the lives ids of a host. A host without an
// open nvd-cpe life has no pair of sources and costs one read.
func histCarryClock(ctx context.Context, tx *sql.Tx, hostID int64, stmt string, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	var pair bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM finding_life WHERE host_id=? AND ecosystem=? AND closed_at IS NULL)`,
		hostID, EcoNVDCPE).Scan(&pair); err != nil || !pair {
		return err
	}
	carry, err := tx.PrepareContext(ctx, stmt)
	if err != nil {
		return err
	}
	defer func() { _ = carry.Close() }()
	for _, id := range ids {
		if _, err := carry.ExecContext(ctx, id, EcoOS, EcoNVDCPE, lifeFlagFixApprox, lifeFlagFixInferred); err != nil {
			return err
		}
	}
	return nil
}

// histOpenChangesSQL reads the package changes histOpenLives matches the new
// groups against: arrivals of a version, of the named packages or from the named
// sources, in the order the last one wins.
const histOpenChangesSQL = `SELECT ` + histChangeCols + ` FROM pkg_changes WHERE host_id=?1 AND new_version<>''
 AND (name IN (SELECT value FROM json_each(?2)) OR source_name IN (SELECT value FROM json_each(?2))) ORDER BY observed_at, id`

// histVendorChanges reads, by package name, all changes of the packages of the vendor-repository lives in gone. Their
// matcher runs apart from the scan, so the change that closes such a life can be older than the previous good scan.
func histVendorChanges(ctx context.Context, tx *sql.Tx, hostID int64, gone []*lifeRow, at int64) (map[string][]*histChange, error) {
	var names []string
	for _, l := range gone {
		if l.Eco == EcoNVDCPE {
			names = append(names, l.Pkg)
		}
	}
	if len(names) == 0 {
		return nil, nil
	}
	chs, err := queryAllTx(ctx, tx, `SELECT `+histChangeCols+` FROM pkg_changes WHERE host_id=?1 AND kind=?2 AND observed_at<=?3
 AND name IN (SELECT value FROM json_each(?4)) ORDER BY observed_at, id`, scanHistChange, hostID, EcoOS, at, hostsJSON(names))
	if err != nil {
		return nil, err
	}
	out := map[string][]*histChange{}
	for i := range chs {
		out[chs[i].Name] = append(out[chs[i].Name], &chs[i])
	}
	return out, nil
}

// histSinceInstalled returns the changes of one package from the last one that left the version installed on, or
// nothing when the package never left it or has it again (then the vulnerability data changed, not the package).
func histSinceInstalled(chs []*histChange, installed string) []*histChange {
	if len(chs) == 0 || chs[len(chs)-1].New == installed {
		return nil
	}
	for i := len(chs) - 1; i >= 0; i-- {
		if chs[i].Old == installed {
			return chs[i:]
		}
	}
	return nil
}

// histCloseLives closes the lives whose group is gone. The reason comes from
// the package changes of the host since the previous good scan: an upgrade of
// the source (fixed) wins over a removal (removed); without a change the
// advisory changed (db_change).
func (s *Store) histCloseLives(ctx context.Context, tx *sql.Tx, hostID int64, gone []*lifeRow, at, prev int64) error {
	chs, err := queryAllTx(ctx, tx, `SELECT `+histChangeCols+` FROM pkg_changes WHERE host_id=? AND observed_at>? AND observed_at<=? ORDER BY observed_at, id`,
		scanHistChange, hostID, prev, at)
	if err != nil {
		return err
	}
	type nk struct{ kind, name string }
	idx := make(map[nk][]*histChange, 2*len(chs))
	for i := range chs {
		c := &chs[i]
		idx[nk{c.Kind, c.Name}] = append(idx[nk{c.Kind, c.Name}], c)
		if c.Source != "" && c.Source != c.Name {
			idx[nk{c.Kind, c.Source}] = append(idx[nk{c.Kind, c.Source}], c)
		}
	}
	// before any life closes: a life of one source that goes leaves its clock to the other
	movable := make([]int64, 0, len(gone))
	for _, l := range gone {
		if l.Eco == EcoOS || l.Eco == EcoNVDCPE {
			movable = append(movable, l.ID)
		}
	}
	if err := histCarryClock(ctx, tx, hostID, histClockToOtherSQL, movable); err != nil {
		return err
	}
	own, err := histVendorChanges(ctx, tx, hostID, gone, at)
	if err != nil {
		return err
	}
	var nRemoved, nDB int
	fixedBy := map[int64]int{}
	// fixed_count of a package change counts CVEs, not finding rows: a life adds one
	// only when no other life closed by the same change has that CVE yet.
	counted := map[int64]map[string]bool{}
	for _, l := range gone {
		kind := histKind(l.Eco)
		var fixed, removed *histChange
		var cands []*histChange
		switch {
		case l.Eco == EcoNVDCPE:
			cands = histSinceInstalled(own[l.Pkg], l.Installed)
		case kind != "":
			cands = append(append(cands, idx[nk{kind, l.GS}]...), idx[nk{kind, l.Pkg}]...)
		}
		for _, c := range cands {
			switch {
			case c.Old != "" && c.New != "":
				if fixed == nil || c.ID > fixed.ID {
					fixed = c
				}
			case c.New == "":
				removed = c
			}
		}
		reason, c := lifeDBChange, (*histChange)(nil)
		switch {
		case fixed != nil:
			reason, c = lifeFixed, fixed
			seen, ok := counted[c.ID]
			if !ok {
				vs, err := queryAllTx(ctx, tx, `SELECT DISTINCT vuln_id FROM finding_life WHERE pkg_change_id=? AND reason=1`,
					func(r *sql.Rows, v *string) error { return r.Scan(v) }, c.ID)
				if err != nil {
					return err
				}
				seen = make(map[string]bool, len(vs))
				for _, v := range vs {
					seen[v] = true
				}
				counted[c.ID] = seen
			}
			if !seen[l.Vuln] {
				seen[l.Vuln] = true
				fixedBy[c.ID]++
			}
		case removed != nil:
			reason, c = lifeRemoved, removed
			nRemoved++
		default:
			nDB++
		}
		var chID sql.NullInt64
		var appr int64
		var to sql.NullInt64
		if c != nil {
			chID, appr = sql.NullInt64{Int64: c.ID, Valid: true}, c.ApprovalID
			to = sql.NullInt64{Int64: c.end(), Valid: true}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE finding_life SET closed_at=?, closed_after=?, reason=?, pkg_change_id=?, approval_id=?, fixed_to=? WHERE id=?`,
			at, prev, reason, chID, appr, to, l.ID); err != nil {
			return err
		}
	}
	for id, n := range fixedBy {
		if _, err := tx.ExecContext(ctx, `UPDATE pkg_changes SET fixed_count=fixed_count+? WHERE id=?`, n, id); err != nil {
			return err
		}
	}
	day := histDay(at)
	for _, f := range []struct {
		field string
		n     int
	}{{"removed", nRemoved}, {"db_closed", nDB}} {
		if err := bumpActivity(ctx, tx, day, hostID, f.field, f.n); err != nil {
			return err
		}
	}
	return nil
}

// histLazyBackfill backfills the open lives of one host from finding_groups
// (still the previous state while a hook runs) when history has no life row of
// the host yet and the global backfill has not finished. It makes the first
// scan after enabling history correct without waiting for HistoryBackfillLives.
func (s *Store) histLazyBackfill(ctx context.Context, tx *sql.Tx, hostID int64, host string, at int64) error {
	var v string
	err := tx.QueryRowContext(ctx, `SELECT v FROM history_state WHERE k='lives_backfill'`).Scan(&v)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	if v == "done" {
		return nil
	}
	var one int
	switch err := tx.QueryRowContext(ctx, `SELECT 1 FROM finding_life WHERE host_id=? LIMIT 1`, hostID).Scan(&one); err {
	case nil:
		return nil
	case sql.ErrNoRows:
	default:
		return err
	}
	return histBackfillHost(ctx, tx, hostID, host, at)
}

// histBackfillHost inserts an open life for every finding_groups key of the
// host that has none: opened_at = first_seen of the oldest group, present_since
// 0 (before recording began), fix_at = opened_at flagged approximate when a fix
// exists. Idempotent (an existing open life is kept).
func histBackfillHost(ctx context.Context, tx *sql.Tx, hostID int64, host string, at int64) error {
	type grp struct {
		lifeRow
		first string
	}
	rows, err := queryAllTx(ctx, tx, `SELECT ecosystem, vuln_id, gs, pkg, installed, sevrank, tier_rank, fixed_version, maxfix, first_seen
FROM finding_groups WHERE host=? ORDER BY ecosystem, vuln_id, gs, sevrank, pkg`, func(r *sql.Rows, g *grp) error {
		return r.Scan(&g.Eco, &g.Vuln, &g.GS, &g.Pkg, &g.Installed, &g.SevRank, &g.TierRank, &g.FixedVersion, &g.HasFix, &g.first)
	}, host)
	if err != nil || len(rows) == 0 {
		return err
	}
	byKey := map[lifeKey]*lifeRow{}
	order := make([]lifeKey, 0, len(rows))
	for i := range rows {
		g := &rows[i]
		opened := at
		if t, err := time.Parse(time.RFC3339Nano, g.first); err == nil && t.Unix() < at {
			opened = t.Unix()
		}
		k := g.key()
		r := byKey[k]
		if r == nil { // ordered worst severity first: the first row is the representative
			g.OpenedAt = opened
			byKey[k] = &g.lifeRow
			order = append(order, k)
			continue
		}
		r.OpenedAt = min(r.OpenedAt, opened)
		r.HasFix = r.HasFix || g.HasFix
	}
	for _, k := range order {
		r := byKey[k]
		var fix sql.NullInt64
		flags := lifeFlagBackfilled
		if r.HasFix {
			fix, flags = sql.NullInt64{Int64: r.OpenedAt, Valid: true}, flags|lifeFlagFixApprox
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO finding_life(host_id, ecosystem, vuln_id, gs, pkg, installed, sevrank, tier_rank, tier_at,
 fixed_version, fix_at, opened_at, opened_after, present_since, flags) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,0,0,?)`,
			hostID, r.Eco, r.Vuln, r.GS, r.Pkg, r.Installed, r.SevRank, r.TierRank, r.OpenedAt, r.FixedVersion, fix, r.OpenedAt, flags); err != nil {
			return err
		}
	}
	return nil
}

// historyBackfillBatch is the number of hosts backfilled per transaction.
const historyBackfillBatch = 25

// HistoryBackfillLives backfills the open finding lives of every host from
// finding_groups, in batches of hosts, one transaction each, resumable (the
// position is kept in history_state) and idempotent. Call it at start-up after
// SetHistory; it does nothing while history is disabled or once finished. A
// host that is scanned before it is reached is backfilled by its own scan.
func (s *Store) HistoryBackfillLives(ctx context.Context) error {
	if !s.hist.Enabled {
		return nil
	}
	var state string
	if err := s.db.QueryRowContext(ctx, `SELECT v FROM history_state WHERE k='lives_backfill'`).Scan(&state); err != nil && err != sql.ErrNoRows {
		return err
	}
	if state == "done" {
		return nil
	}
	for {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		done, err := s.histBackfillBatch(ctx, tx)
		if err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		if done {
			return nil
		}
	}
}

func (s *Store) histBackfillBatch(ctx context.Context, tx *sql.Tx) (bool, error) {
	var pos int64
	var v string
	if err := tx.QueryRowContext(ctx, `SELECT v FROM history_state WHERE k='lives_backfill_pos'`).Scan(&v); err != nil && err != sql.ErrNoRows {
		return false, err
	}
	if v != "" {
		var err error
		if pos, err = strconv.ParseInt(v, 10, 64); err != nil {
			pos = 0
		}
	}
	type hn struct {
		id   int64
		name string
	}
	hosts, err := queryAllTx(ctx, tx, `SELECT id, name FROM hist_hosts WHERE id>? ORDER BY id LIMIT ?`,
		func(r *sql.Rows, h *hn) error { return r.Scan(&h.id, &h.name) }, pos, historyBackfillBatch)
	if err != nil {
		return false, err
	}
	at := s.histNow()
	for _, h := range hosts {
		if err := histBackfillHost(ctx, tx, h.id, h.name, at); err != nil {
			return false, err
		}
	}
	if len(hosts) < historyBackfillBatch {
		_, err = tx.ExecContext(ctx, `INSERT INTO history_state(k,v) VALUES ('lives_backfill','done') ON CONFLICT(k) DO UPDATE SET v='done'`)
		return true, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO history_state(k,v) VALUES ('lives_backfill_pos',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`,
		strconv.FormatInt(hosts[len(hosts)-1].id, 10))
	return false, err
}

// historySweepBatch bounds the lives closed per sweeper transaction.
const historySweepBatch = 5000

// HistorySweepGone closes the open lives of the hosts that have been gone for
// longer than the grace period, with reason host_gone at the time they went
// missing, in batches. It returns the number of lives closed. Run it nightly.
func (s *Store) HistorySweepGone(ctx context.Context) (int, error) {
	if !s.hist.Enabled {
		return 0, nil
	}
	cutoff := s.histNow() - int64(s.hist.GoneGrace/time.Second)
	total := 0
	for {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return total, err
		}
		res, err := tx.ExecContext(ctx, `UPDATE finding_life SET closed_at=h.gone_at, closed_after=h.scan_ok_at, reason=?
FROM hist_hosts h WHERE h.id=finding_life.host_id AND finding_life.id IN (
  SELECT l.id FROM finding_life l JOIN hist_hosts d ON d.id=l.host_id
  WHERE l.closed_at IS NULL AND d.gone_at IS NOT NULL AND d.gone_at<=? LIMIT ?)`, lifeHostGone, cutoff, historySweepBatch)
		if err != nil {
			_ = tx.Rollback()
			return total, err
		}
		if err := tx.Commit(); err != nil {
			return total, err
		}
		n, _ := res.RowsAffected()
		total += int(n)
		if int(n) < historySweepBatch {
			// The hosts are final now: drop the package copies kept for a return.
			if _, err := s.db.ExecContext(ctx, `DELETE FROM pkg_last_good WHERE host_id IN (SELECT id FROM hist_hosts WHERE gone_at IS NOT NULL AND gone_at<=?)`, cutoff); err != nil {
				return total, err
			}
			return total, s.histSweepGoneDeploys(ctx, cutoff)
		}
	}
}

// histEpisodeDelta runs mutate, which changes the finding_life rows of some CVEs
// of one host, and moves the opened and fixed counters of daily_host_activity by
// the change of the (host, CVE) episode counts of those CVEs (histEpisodeCTE), so
// the counters stay equal to the recount of finding_life.
func histEpisodeDelta(ctx context.Context, tx *sql.Tx, hostID int64, vulns []string, mutate func() error) error {
	seen := make(map[string]bool, len(vulns))
	uniq := vulns[:0:0]
	for _, v := range vulns {
		if !seen[v] {
			seen[v] = true
			uniq = append(uniq, v)
		}
	}
	vj, err := json.Marshal(uniq)
	if err != nil {
		return err
	}
	before, err := histEpisodeCounts(ctx, tx, hostID, string(vj))
	if err != nil {
		return err
	}
	if err := mutate(); err != nil {
		return err
	}
	after, err := histEpisodeCounts(ctx, tx, hostID, string(vj))
	if err != nil {
		return err
	}
	for day, a := range after {
		b := before[day]
		if err := bumpActivity(ctx, tx, day, hostID, "opened", a[0]-b[0]); err != nil {
			return err
		}
		if err := bumpActivity(ctx, tx, day, hostID, "fixed", a[1]-b[1]); err != nil {
			return err
		}
	}
	for day, b := range before {
		if _, ok := after[day]; ok {
			continue
		}
		if err := bumpActivity(ctx, tx, day, hostID, "opened", -b[0]); err != nil {
			return err
		}
		if err := bumpActivity(ctx, tx, day, hostID, "fixed", -b[1]); err != nil {
			return err
		}
	}
	return nil
}

// histEpisodeCounts returns, per day, the episodes opened and fixed of the given
// CVEs (a JSON array) on one host.
func histEpisodeCounts(ctx context.Context, tx *sql.Tx, hostID int64, vulnsJSON string) (map[int64][2]int, error) {
	rows, err := tx.QueryContext(ctx, `WITH fl_ep AS (`+histEpisodeSel+` FROM finding_life
 WHERE host_id=?1 AND vuln_id IN (SELECT value FROM json_each(?2)))
SELECT day, SUM(o), SUM(f) FROM (
  SELECT opened_at / 86400 AS day, 1 AS o, 0 AS f FROM fl_ep WHERE flags & 1 = 0 AND (pmax IS NULL OR pmax < opened_at)
  UNION ALL SELECT closed_at / 86400, 0, 1 FROM fl_ep WHERE closed_at IS NOT NULL AND reason = 1 AND rn = 1 AND (nmin IS NULL OR nmin > closed_at)
) GROUP BY day`, hostID, vulnsJSON)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[int64][2]int{}
	for rows.Next() {
		var day int64
		var o, f int
		if err := rows.Scan(&day, &o, &f); err != nil {
			return nil, err
		}
		out[day] = [2]int{o, f}
	}
	return out, rows.Err()
}

// histMarkKEV sets KEV on the findings without a fix whose CVE is on the CISA
// catalogue: the tier of such a life is "now", not "watch".
func histMarkKEV(ctx context.Context, tx *sql.Tx, fs []Finding) error {
	seen := map[string]bool{}
	for i := range fs {
		if fs[i].FixedVersion == "" {
			seen[fs[i].VulnID] = true
		}
	}
	if len(seen) == 0 {
		return nil
	}
	ids := make([]string, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	j, _ := json.Marshal(ids)
	on, err := queryAllTx(ctx, tx, `SELECT cve FROM kev WHERE cve IN (SELECT value FROM json_each(?1))`, func(r *sql.Rows, c *string) error { return r.Scan(c) }, string(j))
	if err != nil {
		return err
	}
	set := make(map[string]bool, len(on))
	for _, c := range on {
		set[c] = true
	}
	for i := range fs {
		fs[i].KEV = set[fs[i].VulnID]
	}
	return nil
}
