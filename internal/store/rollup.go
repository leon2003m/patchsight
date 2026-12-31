package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"patchsight/internal/inventory"
)

// The host rollup: per host, every number the host list, the overview charts
// and the status API need that would otherwise be aggregated over the findings,
// image findings and packages of the whole fleet on each request (table
// host_rollup, migration 0045).
//
// The numbers are computed by the same functions the pages used before
// (hostGroupCounts, hostCriticalSplit and the queries below), only narrowed to
// one host (Scope.only) or run for all hosts at once, and are stored in the
// transaction of every write that changes their inputs:
//
//	partFind   host findings, assessments, advisory matches
//	partSplit  host findings, assessments, the inventory (kernel, origins), KEV/EPSS
//	partPkg    packages and host findings
//	partImg    image findings and scans, containers, image assessments
//	partInv    the inventory snapshot
//
// Anything that changes by the clock alone (an assessment expiring, a no-fix
// finding turning parked) is covered by valid_until: a row past it is
// recomputed at read time (and rewritten by the sweep), so the pages never
// show a stale number. A missing row or one computed under another
// configuration (sig) is treated the same way.

type rollupPart int

const (
	partFind rollupPart = 1 << iota
	partSplit
	partPkg
	partImg
	partInv
	partAll = partFind | partSplit | partPkg | partImg | partInv
)

// hostRollup is the stored summary of one host.
type hostRollup struct {
	// GC are the open host groups per severity rank: n, nofix, parked (groupCounts).
	GC [5][3]int
	// CEHost, CEImg: 0 none, 1 open code-execution finding, 2 one that is remote_unauth.
	CEHost, CEImg int
	// NAHost, NAImg count the findings currently assessed not affected.
	NAHost, NAImg int
	// Split is the CriticalSplit of the open critical groups.
	Split CriticalSplit
	// PkgTotal, PkgVuln, PkgRemote: dpkg packages, those with an open deb finding, and
	// of them those with a remote_unauth one (assessments applied).
	PkgTotal, PkgVuln, PkgRemote int
	// ImgSev are the open findings of the host's successfully scanned container images.
	ImgSev Severities
	// Inventory counts.
	Packages, Upgradable, Containers, OutOfDistro, UnmanagedFiles, UnmanagedProcs int
	// ValidUntil (RFC3339Nano, "" = until a write) is when the clock changes the numbers.
	ValidUntil string
}

func (r *hostRollup) groupCounts() *groupCounts {
	var c groupCounts
	for i := range c {
		c[i].n, c[i].nofix, c[i].parked = r.GC[i][0], r.GC[i][1], r.GC[i][2]
	}
	return &c
}

// take copies the fields of the given parts from src.
func (r *hostRollup) take(src *hostRollup, parts rollupPart) {
	if parts&partFind != 0 {
		r.GC, r.CEHost, r.NAHost, r.ValidUntil = src.GC, src.CEHost, src.NAHost, src.ValidUntil
	}
	if parts&partSplit != 0 {
		r.Split = src.Split
	}
	if parts&partPkg != 0 {
		r.PkgTotal, r.PkgVuln, r.PkgRemote = src.PkgTotal, src.PkgVuln, src.PkgRemote
	}
	if parts&partImg != 0 {
		r.ImgSev, r.NAImg, r.CEImg = src.ImgSev, src.NAImg, src.CEImg
	}
	if parts&partInv != 0 {
		r.Packages, r.Upgradable, r.Containers = src.Packages, src.Upgradable, src.Containers
		r.OutOfDistro, r.UnmanagedFiles, r.UnmanagedProcs = src.OutOfDistro, src.UnmanagedFiles, src.UnmanagedProcs
	}
}

// rollupSig names the configuration the numbers depend on besides the data.
func (s *Store) rollupSig() string {
	return fmt.Sprintf("v2 park=%d third=%t epss=%g", s.parkDays, s.thirdOn, s.thirdEPSSFloor())
}

// computeRollups computes the given parts of the rollup of every host in sc
// (all hosts of the scope, or the single host of Scope.only) from the rows.
func (s *Store) computeRollups(ctx context.Context, sc Scope, parts rollupPart) (map[string]*hostRollup, error) {
	names, err := queryAll(ctx, s.q(), `SELECT name FROM hosts WHERE `+sc.cond("name", "?1"),
		func(r *sql.Rows, v *string) error { return r.Scan(v) }, sc.with(sc.json())...)
	if err != nil {
		return nil, err
	}
	out := make(map[string]*hostRollup, len(names))
	for _, n := range names {
		out[n] = &hostRollup{}
	}
	if parts&(partFind|partSplit) != 0 {
		gc, err := s.hostGroupCounts(ctx, sc)
		if err != nil {
			return nil, err
		}
		if parts&partFind != 0 {
			for h, c := range gc {
				if r := out[h]; r != nil {
					for i := range c {
						r.GC[i] = [3]int{c[i].n, c[i].nofix, c[i].parked}
					}
				}
			}
		}
		if parts&partSplit != 0 {
			cs, err := s.hostCriticalSplit(ctx, sc, gc)
			if err != nil {
				return nil, err
			}
			for h, sp := range cs {
				if r := out[h]; r != nil {
					r.Split = sp
				}
			}
		}
	}
	if parts&partFind != 0 {
		if err := s.rollupFind(ctx, sc, out); err != nil {
			return nil, err
		}
	}
	if parts&partPkg != 0 {
		if err := s.rollupPkg(ctx, sc, out); err != nil {
			return nil, err
		}
	}
	if parts&partImg != 0 {
		if err := s.rollupImg(ctx, sc, out); err != nil {
			return nil, err
		}
	}
	if parts&partInv != 0 {
		if err := s.rollupInv(ctx, sc, out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// rollupFind fills the code-execution level and not-affected count of the host
// findings and ValidUntil.
func (s *Store) rollupFind(ctx context.Context, sc Scope, out map[string]*hostRollup) error {
	now := s.nowStr()
	rows, err := s.q().QueryContext(ctx, `
SELECT host, MAX(remote_unauth) FROM findings
 WHERE impact='code-exec' AND NOT `+activeNotAffected1+` AND NOT `+findingParkedSQL("findings", s.parkCutoff())+sc.hostEq("host")+` GROUP BY host`, sc.with(now)...)
	if err != nil {
		return err
	}
	defer rows.Close() // every return path; the early Close frees the single pool connection
	for rows.Next() {
		var host string
		var remote int
		if err := rows.Scan(&host, &remote); err != nil {
			_ = rows.Close()
			return err
		}
		if r := out[host]; r != nil {
			r.CEHost = 1
			if remote != 0 {
				r.CEHost = 2
			}
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()
	nrows, err := s.q().QueryContext(ctx, `SELECT host, COUNT(*) FROM (`+assessedGroupedSQL+`) WHERE 1`+sc.hostEq("host")+` GROUP BY host`, sc.with(now)...)
	if err != nil {
		return err
	}
	defer nrows.Close() // every return path; the early Close frees the single pool connection
	for nrows.Next() {
		var host string
		var n int
		if err := nrows.Scan(&host, &n); err != nil {
			_ = nrows.Close()
			return err
		}
		if r := out[host]; r != nil {
			r.NAHost = n
		}
	}
	if err := nrows.Err(); err != nil {
		_ = nrows.Close()
		return err
	}
	_ = nrows.Close()

	// when the clock changes the numbers: the next expiry of a current not_affected
	// assessment, the next no-fix group that becomes parked
	until := map[string]time.Time{}
	note := func(host, ts, layout string) {
		t, err := time.Parse(layout, ts)
		if err != nil || out[host] == nil {
			return
		}
		if u, ok := until[host]; !ok || t.Before(u) {
			until[host] = t
		}
	}
	erows, err := s.q().QueryContext(ctx, `SELECT a.host, MIN(a.expires_at) FROM assessments a
 WHERE a.state='not_affected' AND a.expires_at>?1 AND a.id=(SELECT MAX(x.id) FROM assessments x WHERE x.host=a.host AND x.image=a.image AND x.vuln_id=a.vuln_id)`+sc.hostEq("a.host")+` GROUP BY a.host`, sc.with(now)...)
	if err != nil {
		return err
	}
	defer erows.Close() // every return path; the early Close frees the single pool connection
	for erows.Next() {
		var host, ts string
		if err := erows.Scan(&host, &ts); err != nil {
			_ = erows.Close()
			return err
		}
		note(host, ts, expiryLayout)
	}
	if err := erows.Err(); err != nil {
		_ = erows.Close()
		return err
	}
	_ = erows.Close()
	if cutoff := s.parkCutoff(); cutoff != "" {
		prows, err := s.q().QueryContext(ctx, `SELECT host, MIN(first_seen) FROM finding_groups
 WHERE fixed_version='' AND maxfix=0 AND first_seen>=?1`+sc.hostEq("host")+` GROUP BY host`, sc.with(cutoff)...)
		if err != nil {
			return err
		}
		defer prows.Close() // every return path; the early Close frees the single pool connection
		for prows.Next() {
			var host, first string
			if err := prows.Scan(&host, &first); err != nil {
				_ = prows.Close()
				return err
			}
			if t, err := time.Parse(time.RFC3339Nano, first); err == nil {
				note(host, t.Add(time.Duration(s.parkDays)*24*time.Hour).UTC().Format(time.RFC3339Nano), time.RFC3339Nano)
			}
		}
		if err := prows.Err(); err != nil {
			_ = prows.Close()
			return err
		}
		_ = prows.Close()
	}
	for h, t := range until {
		out[h].ValidUntil = t.UTC().Format(time.RFC3339Nano)
	}
	return nil
}

// rollupPkg fills the vulnerable package counts: host_pkg_stats (assessments
// not applied) corrected for the packages whose findings are all assessed not
// affected.
func (s *Store) rollupPkg(ctx context.Context, sc Scope, out map[string]*hostRollup) error {
	type pkgDelta struct{ vuln, remote int }
	delta := map[string]pkgDelta{}
	// A package is open when it has a deb or nvd-cpe finding that is neither assessed not_affected nor
	// parked (park.go), the same rule as the /vulns list. host_pkg_stats counts every package with a
	// finding, so the packages with an assessed or a parked finding are corrected here.
	parked := findingParkedSQL("findings", s.parkCutoff())
	parkedF := findingParkedSQL("f", s.parkCutoff())
	drows, err := s.q().QueryContext(ctx, `
SELECT t.host,
  (CASE WHEN EXISTS (SELECT 1 FROM findings WHERE findings.host=t.host AND findings.pkg=t.pkg AND findings.ecosystem IN ('deb','nvd-cpe') AND NOT `+activeNotAffected1+` AND NOT `+parked+`) THEN 0 ELSE -1 END) * (SELECT COUNT(*) FROM packages WHERE packages.host=t.host AND packages.name=t.pkg),
  ((CASE WHEN EXISTS (SELECT 1 FROM findings WHERE findings.host=t.host AND findings.pkg=t.pkg AND findings.ecosystem IN ('deb','nvd-cpe') AND findings.remote_unauth=1 AND NOT `+activeNotAffected1+` AND NOT `+parked+`) THEN 1 ELSE 0 END)
   - (CASE WHEN EXISTS (SELECT 1 FROM findings WHERE findings.host=t.host AND findings.pkg=t.pkg AND findings.ecosystem IN ('deb','nvd-cpe') AND findings.remote_unauth=1) THEN 1 ELSE 0 END)) * (SELECT COUNT(*) FROM packages WHERE packages.host=t.host AND packages.name=t.pkg)
FROM (SELECT f.host AS host, f.pkg AS pkg FROM findings f JOIN (`+currentNotAffected1+`) ON na_host=f.host AND na_vuln=f.vuln_id WHERE f.ecosystem IN ('deb','nvd-cpe')`+sc.hostEq("f.host")+`
      UNION SELECT f.host, f.pkg FROM findings f WHERE f.ecosystem IN ('deb','nvd-cpe') AND `+parkedF+sc.hostEq("f.host")+`) t`, sc.with(s.nowStr())...)
	if err != nil {
		return err
	}
	defer drows.Close() // every return path; the early Close frees the single pool connection
	for drows.Next() {
		var host string
		var dv, dr int
		if err := drows.Scan(&host, &dv, &dr); err != nil {
			_ = drows.Close()
			return err
		}
		d := delta[host]
		delta[host] = pkgDelta{d.vuln + dv, d.remote + dr}
	}
	if err := drows.Err(); err != nil {
		_ = drows.Close()
		return err
	}
	_ = drows.Close()
	prows, err := s.q().QueryContext(ctx, `SELECT host, packages, vuln, vuln_remote FROM host_pkg_stats WHERE 1`+sc.hostEq("host"), sc.with()...)
	if err != nil {
		return err
	}
	defer prows.Close()
	for prows.Next() {
		var host string
		var total, vuln, remote int
		if err := prows.Scan(&host, &total, &vuln, &remote); err != nil {
			return err
		}
		if r := out[host]; r != nil {
			r.PkgTotal, r.PkgVuln, r.PkgRemote = total, vuln+delta[host].vuln, remote+delta[host].remote
		}
	}
	return prows.Err()
}

// rollupImg fills the counts of the findings of each host's successfully scanned
// container images (one count per container and finding, assessed ones taken
// out), the assessed ones and the code-execution level of the images.
func (s *Store) rollupImg(ctx context.Context, sc Scope, out map[string]*hostRollup) error {
	assessed := imageAssessedCounts
	if sc.host != "" {
		assessed = strings.Replace(imageAssessedCounts, "GROUP BY c.host, f.severity", "WHERE c.host="+hostParam+" GROUP BY c.host, f.severity", 1)
	}
	rows, err := s.q().QueryContext(ctx, `
SELECT c.host, SUM(d.crit), SUM(d.high), SUM(d.med), SUM(d.low), SUM(d.unk), MAX(d.ce) FROM containers c
  JOIN image_scans s ON s.digest=c.image_digest AND s.ok=1
  JOIN image_summary d ON d.digest=c.image_digest
WHERE c.ref_ok=1`+sc.hostEq("c.host")+` GROUP BY c.host`, sc.with()...)
	if err != nil {
		return err
	}
	defer rows.Close() // every return path; the early Close frees the single pool connection
	for rows.Next() {
		var host string
		var v Severities
		var ce int
		if err := rows.Scan(&host, &v.Critical, &v.High, &v.Medium, &v.Low, &v.Unknown, &ce); err != nil {
			_ = rows.Close()
			return err
		}
		if r := out[host]; r != nil {
			r.ImgSev, r.CEImg = v, ce
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()
	arows, err := s.q().QueryContext(ctx, `SELECT host, severity, n FROM (`+assessed+`)`, sc.with(s.nowStr())...)
	if err != nil {
		return err
	}
	defer arows.Close()
	for arows.Next() {
		var host, sev string
		var n int
		if err := arows.Scan(&host, &sev, &n); err != nil {
			return err
		}
		if r := out[host]; r != nil {
			r.ImgSev.Add(sev, -n)
			r.NAImg += n
		}
	}
	return arows.Err()
}

// rollupInv fills the inventory counts.
func (s *Store) rollupInv(ctx context.Context, sc Scope, out map[string]*hostRollup) error {
	rows, err := s.q().QueryContext(ctx, `
SELECT h.name,
  (SELECT COUNT(*) FROM packages   WHERE host=h.name),
  (SELECT COUNT(*) FROM upgradable WHERE host=h.name),
  (SELECT COUNT(*) FROM containers WHERE host=h.name),
  (SELECT COUNT(*) FROM out_of_distro WHERE host=h.name),
  (SELECT COUNT(*) FROM unmanaged_all u WHERE u.host=h.name AND u.kind IN ('file','kmod') AND u.class='' AND NOT `+confMatchedSQL+` AND NOT `+moduleExplainsSQL+`),
  (SELECT COUNT(*) FROM unmanaged u WHERE u.host=h.name AND u.kind='process' AND NOT `+confMatchedSQL+` AND NOT `+moduleExplainsSQL+`)
FROM hosts h WHERE `+sc.cond("h.name", "?1"), sc.with(sc.json())...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var host string
		var r hostRollup
		if err := rows.Scan(&host, &r.Packages, &r.Upgradable, &r.Containers, &r.OutOfDistro, &r.UnmanagedFiles, &r.UnmanagedProcs); err != nil {
			return err
		}
		if o := out[host]; o != nil {
			o.take(&r, partInv)
		}
	}
	return rows.Err()
}

// rollupAssess are the parts an assessment of a host changes (not the inventory).
const rollupAssess = partFind | partSplit | partPkg | partImg

// rollupBatch is how many hosts are recomputed one by one (each narrowed to its
// own rows) before one pass over the whole scope is cheaper.
const rollupBatch = 50

// computeFor computes the parts for the given hosts, narrowed to each when they
// are few, else (and for nil) in one pass over sc (every host of the scope).
func (s *Store) computeFor(ctx context.Context, sc Scope, hosts []string, parts rollupPart) (map[string]*hostRollup, error) {
	if hosts == nil || len(hosts) > rollupBatch {
		return s.computeRollups(ctx, sc, parts)
	}
	out := map[string]*hostRollup{}
	for _, h := range hosts {
		m, err := s.computeRollups(ctx, sc.only(h), parts)
		if err != nil {
			return nil, err
		}
		for k, v := range m {
			out[k] = v
		}
	}
	return out, nil
}

// refreshRollups recomputes the given parts of the rollups of hosts (nil = every
// host) inside the write transaction tx, and rewrites the rows. A host without
// a row (or with one of another configuration) gets every part. Rows of hosts
// that are not in the inventory are removed.
func (s *Store) refreshRollups(ctx context.Context, tx *sql.Tx, hosts []string, parts rollupPart) error {
	st := *s
	st.txq = tx
	if err := st.refreshRollupsIn(ctx, tx, hosts, parts); err != nil {
		return err
	}
	if parts&(partFind|partSplit|partImg) != 0 { // the stored header of /vulns and /fix reads what these parts read
		if err := bumpHeaderGen(ctx, tx, hosts); err != nil {
			return err
		}
	}
	if parts&rollupAssess == rollupAssess { // an assessment changed: count the packages of its findings again
		return s.refreshPackageVuln(ctx, tx)
	}
	return nil
}

type rollupRow struct {
	host  string
	body  string
	sig   string
	until string
}

func (s *Store) refreshRollupsIn(ctx context.Context, tx *sql.Tx, hosts []string, parts rollupPart) error {
	sig := s.rollupSig()
	all := hosts == nil
	var existing []rollupRow
	var err error
	if all {
		existing, err = queryAllTx(ctx, tx, `SELECT host, body, sig FROM host_rollup`,
			func(r *sql.Rows, v *rollupRow) error { return r.Scan(&v.host, &v.body, &v.sig) })
	} else {
		b, _ := json.Marshal(hosts)
		existing, err = queryAllTx(ctx, tx, `SELECT host, body, sig FROM host_rollup WHERE host IN (SELECT value FROM json_each(?1))`,
			func(r *sql.Rows, v *rollupRow) error { return r.Scan(&v.host, &v.body, &v.sig) }, string(b))
	}
	if err != nil {
		return err
	}
	have := map[string]*hostRollup{}
	for _, e := range existing {
		if e.sig != sig {
			continue // computed under another configuration: all parts again
		}
		var r hostRollup
		if json.Unmarshal([]byte(e.body), &r) == nil {
			have[e.host] = &r
		}
	}
	scope := AllScope
	fresh, err := s.computeFor(ctx, scope, hosts, parts)
	if err != nil {
		return err
	}
	if !all { // a pass over the whole scope computed more hosts than asked for
		want := make(map[string]bool, len(hosts))
		for _, h := range hosts {
			want[h] = true
		}
		for h := range fresh {
			if !want[h] {
				delete(fresh, h)
			}
		}
	}
	var missing []string
	for h := range fresh {
		if have[h] == nil {
			missing = append(missing, h)
		}
	}
	slices.Sort(missing)
	rest := partAll &^ parts
	var more map[string]*hostRollup
	if len(missing) > 0 && rest != 0 {
		if more, err = s.computeFor(ctx, scope, missing, rest); err != nil {
			return err
		}
	}
	now := s.ts()
	for h, f := range fresh {
		r := have[h]
		if r == nil {
			r = &hostRollup{}
			r.take(more[h], rest)
		}
		r.take(f, parts)
		body, err := json.Marshal(r)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO host_rollup(host, body, valid_until, sig, computed_at) VALUES (?,?,?,?,?)
ON CONFLICT(host) DO UPDATE SET body=excluded.body, valid_until=excluded.valid_until, sig=excluded.sig, computed_at=excluded.computed_at`,
			h, string(body), r.ValidUntil, sig, now); err != nil {
			return err
		}
	}
	if all {
		_, err = tx.ExecContext(ctx, `DELETE FROM host_rollup WHERE host NOT IN (SELECT name FROM hosts)`)
		return err
	}
	for _, h := range hosts {
		if _, ok := fresh[h]; !ok { // not in the inventory
			if _, err := tx.ExecContext(ctx, `DELETE FROM host_rollup WHERE host=?`, h); err != nil {
				return err
			}
		}
	}
	return nil
}

// snapshotHash fingerprints what the inventory-derived rollup parts (critical
// split, package counts, container image link, inventory counts) read from a
// host snapshot, so an unchanged host is not recomputed on every refresh.
func snapshotHash(h HostSnapshot) string {
	d := sha256.New()
	w := func(ss ...string) {
		for _, s := range ss {
			_, _ = d.Write([]byte(s))
			_, _ = d.Write([]byte{0})
		}
	}
	reboot := "?"
	if h.RebootRequired != nil {
		reboot = fmt.Sprint(*h.RebootRequired)
	}
	if h.TenantID != "" { // the tenant decides which confirmations count
		w("tenant", h.TenantID)
	}
	w(h.Name, reboot, h.VirtContainer, fmt.Sprint(len(h.Packages), len(h.Upgradable), len(h.Containers)))
	if h.VirtMachine != "" { // only when reported: hosts without the item keep their hash
		w("machine", h.VirtMachine)
	}
	for _, p := range h.Packages {
		w(p.Name, p.Version, p.Arch, p.SourceName, p.SourceVersion)
	}
	if h.Origin != nil {
		w("origin", fmt.Sprint(h.Origin.Known))
		for _, p := range h.Origin.Packages {
			w(p.Name, p.Version, p.Origin)
		}
	}
	for _, r := range []*inventory.Result[string]{h.Files, h.Procs} {
		if r == nil {
			w("-")
			continue
		}
		w(strconv.Itoa(len(r.Items)), classKey(r.Classes))
	}
	for _, c := range h.Containers {
		w(c.Name, c.ImageDigest, c.ScanRef)
	}
	// the software modules decide which entries of the unmanaged lists count (moduleExplainsSQL)
	if h.Lang == nil {
		w("nolang")
	} else {
		for _, p := range h.Lang.Packages {
			if p.IsModule() {
				w("module", p.Ecosystem, p.Path)
			}
		}
	}
	return hex.EncodeToString(d.Sum(nil))
}

// classKey is a stable text of a path class map (the classes change what the inventory counts as unknown).
func classKey(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for p := range m {
		keys = append(keys, p)
	}
	slices.Sort(keys)
	var b strings.Builder
	for _, p := range keys {
		b.WriteString(p + "=" + m[p] + ";")
	}
	return b.String()
}

// refreshRollupsAfterSnapshot brings the rollups in line with a new inventory:
// the inventory-derived parts of the hosts whose snapshot changed (or that have
// no rollup yet) are recomputed, the others keep theirs; hosts that left are
// dropped.
func (s *Store) refreshRollupsAfterSnapshot(ctx context.Context, tx *sql.Tx, hosts []HostSnapshot, old [][2]string) error {
	was := make(map[string]string, len(old))
	for _, o := range old {
		was[o[0]] = o[1]
	}
	var changed []string
	hashes := map[string]string{}
	for _, h := range hosts {
		hh := snapshotHash(h)
		hashes[h.Name] = hh
		if was[h.Name] != hh {
			changed = append(changed, h.Name)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM host_rollup WHERE host NOT IN (SELECT name FROM hosts)`); err != nil {
		return err
	}
	if len(changed) == 0 {
		return nil
	}
	slices.Sort(changed)
	var which []string = changed
	if len(changed) == len(hosts) && len(hosts) > rollupBatch {
		which = nil // everyone: one pass
	}
	if err := s.refreshRollups(ctx, tx, which, partSplit|partPkg|partImg|partInv); err != nil {
		return err
	}
	for _, h := range changed {
		if _, err := tx.ExecContext(ctx, `UPDATE host_rollup SET inv_hash=? WHERE host=?`, hashes[h], h); err != nil {
			return err
		}
	}
	return nil
}

// refreshImageSummary rewrites the severity counts and code-execution level of
// one digest from its findings (the same SQL as the backfill of migration 0045).
func refreshImageSummary(ctx context.Context, tx *sql.Tx, digest string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM image_summary WHERE digest=?`, digest); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO image_summary(digest, crit, high, med, low, unk, ce)
SELECT digest, SUM(upper(severity)='CRITICAL'), SUM(upper(severity)='HIGH'), SUM(upper(severity)='MEDIUM'), SUM(upper(severity)='LOW'),
  SUM(upper(severity) NOT IN ('CRITICAL','HIGH','MEDIUM','LOW')),
  COALESCE(MAX(CASE WHEN impact='code-exec' THEN 1+(remote_unauth<>0) END),0)
FROM image_findings WHERE digest=? GROUP BY digest`, digest)
	return err
}

// refreshImageClassCells rewrites the key class cells of one digest from its findings (migration 0082).
func refreshImageClassCells(ctx context.Context, tx *sql.Tx, digest string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM image_class_cells WHERE digest=?`, digest); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO image_class_cells(digest,tier_rank,sevrank,remote_unauth,impact_rank,hasfix,status,vex_status,n)
SELECT digest,tier_rank,sevrank,remote_unauth,impact_rank,hasfix,status,vex_status,COUNT(*) FROM image_findings WHERE digest=?
GROUP BY tier_rank,sevrank,remote_unauth,impact_rank,hasfix,status,vex_status`, digest)
	return err
}

// rollupHostsOfDigest are the hosts that run a container of the image digest.
func rollupHostsOfDigest(ctx context.Context, tx *sql.Tx, digest string) ([]string, error) {
	return queryAllTx(ctx, tx, `SELECT DISTINCT host FROM containers WHERE image_digest=?`,
		func(r *sql.Rows, v *string) error { return r.Scan(v) }, digest)
}

// refreshRollupsOfDigest recomputes the image part for the hosts that run digest.
func (s *Store) refreshRollupsOfDigest(ctx context.Context, tx *sql.Tx, digest string) error {
	hs, err := rollupHostsOfDigest(ctx, tx, digest)
	if err != nil || len(hs) == 0 {
		return err
	}
	return s.refreshRollups(ctx, tx, hs, partImg)
}

// rollups returns the rollup of every host in sc. A host whose row is missing,
// stale (past valid_until) or of another configuration is computed on the spot.
func (s *Store) rollups(ctx context.Context, sc Scope) (map[string]*hostRollup, error) {
	type row struct {
		name              string
		body, until, sigs sql.NullString
	}
	rows, err := queryAll(ctx, s.q(), `SELECT h.name, r.body, r.valid_until, r.sig FROM hosts h LEFT JOIN host_rollup r ON r.host=h.name WHERE `+sc.cond("h.name", "?1"),
		func(r *sql.Rows, v *row) error { return r.Scan(&v.name, &v.body, &v.until, &v.sigs) }, sc.with(sc.json())...)
	if err != nil {
		return nil, err
	}
	sig, now := s.rollupSig(), s.now()
	out := make(map[string]*hostRollup, len(rows))
	var bad []string
	for _, r := range rows {
		var h hostRollup
		if !r.body.Valid || r.sigs.String != sig || json.Unmarshal([]byte(r.body.String), &h) != nil || rollupStale(r.until.String, now) {
			bad = append(bad, r.name)
			continue
		}
		out[r.name] = &h
	}
	if len(bad) == 0 {
		return out, nil
	}
	fresh, err := s.computeFor(ctx, sc, bad, partAll)
	if err != nil {
		return nil, err
	}
	for _, h := range bad {
		if f := fresh[h]; f != nil {
			out[h] = f
		}
	}
	return out, nil
}

func rollupStale(until string, now time.Time) bool {
	if until == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339Nano, until)
	return err != nil || !now.Before(t)
}

// RefreshRollups writes the rollup of every host that has none, has a stale
// one or one of another configuration (a first start after the migration, a
// changed park or third-party setting, a clock-driven change). It is cheap when
// nothing is due. Call it at start-up after the configuration setters and from
// the periodic sweep.
func (s *Store) RefreshRollups(ctx context.Context) error {
	sig, now := s.rollupSig(), s.now()
	rows, err := queryAll(ctx, s.db, `SELECT h.name, r.body, r.valid_until, r.sig FROM hosts h LEFT JOIN host_rollup r ON r.host=h.name`,
		func(r *sql.Rows, v *struct {
			name              string
			body, until, sigs sql.NullString
		}) error {
			return r.Scan(&v.name, &v.body, &v.until, &v.sigs)
		})
	if err != nil {
		return err
	}
	var due []string
	for _, r := range rows {
		if !r.body.Valid || r.sigs.String != sig || rollupStale(r.until.String, now) {
			due = append(due, r.name)
		}
	}
	if len(due) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := s.refreshRollups(ctx, tx, due, partAll); err != nil {
		return err
	}
	return tx.Commit()
}

// VerifyRollups recomputes every rollup from the rows and returns the hosts
// whose stored summary differs (a missing or stale row is not a mismatch: it is
// recomputed on read). For the self-check test and diagnostics.
func (s *Store) VerifyRollups(ctx context.Context) ([]string, error) {
	fresh, err := s.computeRollups(ctx, AllScope, partAll)
	if err != nil {
		return nil, err
	}
	rows, err := queryAll(ctx, s.db, `SELECT host, body, valid_until FROM host_rollup`,
		func(r *sql.Rows, v *rollupRow) error { return r.Scan(&v.host, &v.body, &v.until) })
	if err != nil {
		return nil, err
	}
	var bad []string
	now := s.now()
	for _, e := range rows {
		if rollupStale(e.until, now) { // recomputed on read
			continue
		}
		f := fresh[e.host]
		if f == nil {
			bad = append(bad, e.host+" (no such host)")
			continue
		}
		want, _ := json.Marshal(f)
		if e.body != string(want) {
			bad = append(bad, e.host)
		}
	}
	// the per-digest summary the image part is built from
	var diff int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM (
 SELECT digest, SUM(upper(severity)='CRITICAL') c, SUM(upper(severity)='HIGH') h, SUM(upper(severity)='MEDIUM') m, SUM(upper(severity)='LOW') l,
  SUM(upper(severity) NOT IN ('CRITICAL','HIGH','MEDIUM','LOW')) u, COALESCE(MAX(CASE WHEN impact='code-exec' THEN 1+(remote_unauth<>0) END),0) e
  FROM image_findings GROUP BY digest
 EXCEPT SELECT digest, crit, high, med, low, unk, ce FROM image_summary)`).Scan(&diff); err != nil {
		return nil, err
	}
	var extra int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM image_summary WHERE digest NOT IN (SELECT digest FROM image_findings)`).Scan(&extra); err != nil {
		return nil, err
	}
	if diff+extra > 0 {
		bad = append(bad, "image_summary")
	}
	slices.Sort(bad)
	return bad, nil
}

// findingParkedSQL is the parked test (park.go) on a row of the findings table with the
// given alias: no fixed version and first seen before the cutoff. "0" when parking is off.
// The cutoff is built from digits and fixed punctuation, so it is inlined.
func findingParkedSQL(alias, cutoff string) string {
	if cutoff == "" {
		return "0"
	}
	return "(" + alias + ".fixed_version='' AND " + alias + ".first_seen<'" + cutoff + "')"
}
