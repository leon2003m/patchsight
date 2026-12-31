package store

import (
	"context"
	"database/sql"
	"strings"
)

// Vendor verdict sources.
const (
	VendorDebian = "debian"
	VendorRedHat = "redhat"
	VendorUbuntu = "ubuntu"
)

// RedHatFamily lists the OS ids (hosts.os_id) whose packages are rebuilds of Red Hat's: the Red Hat verdicts
// apply to them. "redhat", "centos", "rocky", "alma" and "oracle" are what the inventory stores
// (inventory.OSRedHat ...); "rhel" and "almalinux" are the names of os-release and are kept for a host that
// reports them that way. Keep vendorOf in step.
var RedHatFamily = []string{"redhat", "centos", "rocky", "alma", "oracle", "rhel", "almalinux"}

// Normalized vendor verdicts. Display only: a verdict never hides, parks or
// re-counts a finding.
const (
	VerdictWontFix     = "will_not_fix"
	VerdictDeferred    = "deferred"
	VerdictMinor       = "minor"
	VerdictAffected    = "affected"
	VerdictNotAffected = "not_affected"
	VerdictUnknown     = "unknown"
)

// VendorVerdict is what one distribution says about one CVE in one package of
// one release. Note and RawState are cleaned text from an untrusted feed (the
// templates escape them); URL is built from the validated CVE id.
type VendorVerdict struct {
	Source, Release, Pkg, CVE string
	Verdict                   string
	RawState, Note, URL       string
}

// VerdictLabel is the fixed UI text of a verdict.
func VerdictLabel(v string) string {
	switch v {
	case VerdictWontFix:
		return "will not fix"
	case VerdictDeferred:
		return "fix deferred"
	case VerdictMinor:
		return "minor issue"
	case VerdictAffected:
		return "affected"
	case VerdictNotAffected:
		return "not affected"
	}
	return "unknown"
}

// SourceLabel is the fixed UI name of a verdict source.
func (v VendorVerdict) SourceLabel() string {
	switch v.Source {
	case VendorDebian:
		return "Debian"
	case VendorRedHat:
		return "Red Hat"
	}
	return v.Source
}

// VendorState is the state of one verdict source.
type VendorState struct {
	Source, LastTry, LastOK, DataDate, Error string
	Rows                                     int
}

const vendorInsert = `INSERT OR IGNORE INTO vendor_verdicts(source,release,pkg,cve,verdict,raw_state,note,url) VALUES (?,?,?,?,?,?,?,?)`

func insertVerdicts(ctx context.Context, tx *sql.Tx, rows []VendorVerdict) error {
	st, err := tx.PrepareContext(ctx, vendorInsert)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }() // the transaction reports the outcome
	for _, r := range rows {
		if _, err := st.ExecContext(ctx, r.Source, r.Release, r.Pkg, r.CVE, r.Verdict, r.RawState, r.Note, r.URL); err != nil {
			return err
		}
	}
	return nil
}

// ReplaceVendorSource replaces all verdicts of one source and records the
// success, in one short transaction (on any error the old data stays).
func (s *Store) ReplaceVendorSource(ctx context.Context, source string, rows []VendorVerdict, dataDate string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM vendor_verdicts WHERE source=?`, source); err != nil {
		return err
	}
	if err := insertVerdicts(ctx, tx, rows); err != nil {
		return err
	}
	if err := s.rebuildSortData(ctx, tx); err != nil { // the vendor ranks of the groups and CVEs
		return err
	}
	now := s.ts()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO vendor_feeds(source,last_try,last_ok,rows,data_date,error) VALUES (?,?,?,?,?,'')
		 ON CONFLICT(source) DO UPDATE SET last_try=excluded.last_try,last_ok=excluded.last_ok,rows=excluded.rows,data_date=excluded.data_date,error=''`,
		source, now, now, len(rows), dataDate); err != nil {
		return err
	}
	return tx.Commit()
}

// SaveVendorFailure records a failed attempt; data and last success stay.
func (s *Store) SaveVendorFailure(ctx context.Context, source, msg string) error {
	msg = failureText(msg)
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO vendor_feeds(source,last_try,error) VALUES (?,?,?)
		 ON CONFLICT(source) DO UPDATE SET last_try=excluded.last_try,error=excluded.error`,
		source, s.ts(), msg)
	return err
}

// ClearVendorSource removes a source's data and state (it was switched off).
func (s *Store) ClearVendorSource(ctx context.Context, source string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, q := range []string{`DELETE FROM vendor_verdicts WHERE source=?`, `DELETE FROM vendor_feeds WHERE source=?`} {
		if _, err := tx.ExecContext(ctx, q, source); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM vendor_cve_cache WHERE source=?`, source); err != nil {
		return err
	}
	if err := s.rebuildSortData(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// VendorStates returns the state of the sources that were ever tried.
func (s *Store) VendorStates(ctx context.Context) (map[string]VendorState, error) {
	rows, err := queryAll(ctx, s.db, `SELECT source,last_try,last_ok,rows,data_date,error FROM vendor_feeds`,
		func(r *sql.Rows, v *VendorState) error {
			return r.Scan(&v.Source, &v.LastTry, &v.LastOK, &v.Rows, &v.DataDate, &v.Error)
		})
	return indexBy(rows, func(v VendorState) string { return v.Source }), err
}

// vendorOf maps a host's OS to the verdict source and release ("", "" = none).
func vendorOf(osID, osVersion string) (source, release string) {
	switch osID {
	case "debian":
		if c := DebianCodename(osVersion); c != "" {
			return VendorDebian, c
		}
	case "ubuntu":
		if c := UbuntuCodename(osVersion); c != "" {
			return VendorUbuntu, c
		}
	case "redhat", "centos", "rocky", "alma", "oracle", "rhel", "almalinux": // RedHatFamily
		major, _, _ := strings.Cut(osVersion, ".")
		if major != "" && len(major) <= 2 && strings.Trim(major, "0123456789") == "" {
			return VendorRedHat, major
		}
	}
	return "", ""
}

// DebianCodename maps a Debian major version to its release name.
func DebianCodename(major string) string {
	return map[string]string{"9": "stretch", "10": "buster", "11": "bullseye", "12": "bookworm", "13": "trixie", "14": "forky"}[major]
}

// UbuntuCodename maps an Ubuntu YY.MM version to its release name.
func UbuntuCodename(ver string) string {
	return map[string]string{"14.04": "trusty", "16.04": "xenial", "18.04": "bionic", "20.04": "focal", "22.04": "jammy",
		"24.04": "noble", "24.10": "oracular", "25.04": "plucky", "25.10": "questing", "26.04": "resolute"}[ver]
}

// DebianReleasesOnHosts returns the codenames of the Debian releases the hosts run.
func (s *Store) DebianReleasesOnHosts(ctx context.Context) ([]string, error) {
	vs, err := queryAll(ctx, s.db, `SELECT DISTINCT os_version FROM hosts WHERE os_id='debian'`,
		func(r *sql.Rows, v *string) error { return r.Scan(v) })
	var out []string
	for _, v := range vs {
		if c := DebianCodename(v); c != "" {
			out = append(out, c)
		}
	}
	return out, err
}

// FindingCVEs returns the distinct CVE ids of the findings of hosts whose
// os_id is one of osIDs: the only CVEs a per-CVE adapter ever asks about.
func (s *Store) FindingCVEs(ctx context.Context, osIDs ...string) ([]string, error) {
	if len(osIDs) == 0 {
		return nil, nil
	}
	args := make([]any, len(osIDs))
	for i, o := range osIDs {
		args[i] = o
	}
	ph := strings.TrimSuffix(strings.Repeat("?,", len(osIDs)), ",")
	return queryAll(ctx, s.db, `SELECT DISTINCT f.vuln_id FROM findings f JOIN hosts h ON h.name=f.host
		WHERE h.os_id IN (`+ph+`) AND f.vuln_id LIKE 'CVE-%' ORDER BY f.vuln_id`,
		func(r *sql.Rows, v *string) error { return r.Scan(v) }, args...)
}

// RHELFamily lists the os_id values whose verdicts come from Red Hat.
var RHELFamily = []string{"rhel", "rocky", "almalinux", "centos"}

// CVEQueryState is when a CVE was last asked of a per-CVE source.
type CVEQueryState struct{ LastTry, LastOK, Error string }

// VendorCVEStates returns the per-CVE query state of a source.
func (s *Store) VendorCVEStates(ctx context.Context, source string) (map[string]CVEQueryState, error) {
	type row struct {
		cve string
		CVEQueryState
	}
	rows, err := queryAll(ctx, s.db, `SELECT cve,last_try,last_ok,error FROM vendor_cve_cache WHERE source=?`,
		func(r *sql.Rows, v *row) error { return r.Scan(&v.cve, &v.LastTry, &v.LastOK, &v.Error) }, source)
	out := make(map[string]CVEQueryState, len(rows))
	for _, r := range rows {
		out[r.cve] = r.CVEQueryState
	}
	return out, err
}

// SaveVendorCVE replaces the verdicts of one source for one CVE (rows may be empty:
// Red Hat has nothing to say) and records the query, in one small transaction.
func (s *Store) SaveVendorCVE(ctx context.Context, source, cve string, rows []VendorVerdict) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM vendor_verdicts WHERE source=? AND cve=?`, source, cve); err != nil {
		return err
	}
	if err := insertVerdicts(ctx, tx, rows); err != nil {
		return err
	}
	if err := s.refreshCVERanks(ctx, tx, cve); err != nil { // the vendor ranks of this CVE's groups and sort rows
		return err
	}
	now := s.ts()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO vendor_cve_cache(source,cve,last_try,last_ok,error,not_found) VALUES (?,?,?,?,'',0)
		 ON CONFLICT(source,cve) DO UPDATE SET last_try=excluded.last_try,last_ok=excluded.last_ok,error='',not_found=0`, source, cve, now, now); err != nil {
		return err
	}
	return tx.Commit()
}

// SaveVendorCVENotFound records an HTTP 404 for one CVE: the source knows nothing on it. Unlike an answer
// with zero verdict rows, the doctor counts this to find a wrong base URL.
func (s *Store) SaveVendorCVENotFound(ctx context.Context, source, cve string) error {
	if err := s.SaveVendorCVE(ctx, source, cve, nil); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `UPDATE vendor_cve_cache SET not_found=1 WHERE source=? AND cve=?`, source, cve)
	return err
}

// SaveVendorCVEFailure records a failed query of one CVE; its data stays.
func (s *Store) SaveVendorCVEFailure(ctx context.Context, source, cve, msg string) error {
	if len(msg) > 300 {
		msg = strings.ToValidUTF8(msg[:300], "?")
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO vendor_cve_cache(source,cve,last_try,error) VALUES (?,?,?,?)
		 ON CONFLICT(source,cve) DO UPDATE SET last_try=excluded.last_try,error=excluded.error`, source, cve, s.ts(), msg)
	return err
}

// PruneVendorCVE removes a per-CVE source's data of CVEs that no longer have a
// finding on a host of its family (keep = the current set).
func (s *Store) PruneVendorCVE(ctx context.Context, source string, keep []string) (int, error) {
	have, err := queryAll(ctx, s.db, `SELECT cve FROM vendor_cve_cache WHERE source=?`, func(r *sql.Rows, v *string) error { return r.Scan(v) }, source)
	if err != nil {
		return 0, err
	}
	k := make(map[string]bool, len(keep))
	for _, c := range keep {
		k[c] = true
	}
	var gone []string
	for _, c := range have {
		if !k[c] {
			gone = append(gone, c)
		}
	}
	if len(gone) == 0 {
		return 0, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	for _, c := range gone {
		if _, err := tx.ExecContext(ctx, `DELETE FROM vendor_verdicts WHERE source=? AND cve=?`, source, c); err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM vendor_cve_cache WHERE source=? AND cve=?`, source, c); err != nil {
			return 0, err
		}
	}
	return len(gone), tx.Commit()
}

// VerdictKey identifies the verdict of one finding (see VerdictKeyOf).
type VerdictKey struct{ Host, VulnID, Pkg string }

// VerdictKeyOf is the key under which VerdictsOf returns the verdict of f: the
// source package of an OS finding, else the package.
func VerdictKeyOf(f Finding) VerdictKey {
	p := f.SourceName
	if p == "" {
		p = f.Pkg
	}
	return VerdictKey{f.Host, f.VulnID, p}
}

// VerdictsOf returns the vendor verdicts that apply to the given host findings,
// by VerdictKeyOf. A finding without a verdict is absent. It is a pure lookup
// of stored public vendor data: the caller passes findings it was allowed to
// see (already tenant scoped), and the result says nothing about hosts that
// were not passed in. Container findings (no host OS) must not be passed.
func (s *Store) VerdictsOf(ctx context.Context, fs []Finding) (map[VerdictKey]VendorVerdict, error) {
	out := map[VerdictKey]VendorVerdict{}
	if len(fs) == 0 {
		return out, nil
	}
	hostSet := map[string]bool{}
	for _, f := range fs {
		hostSet[f.Host] = true
	}
	hosts := make([]string, 0, len(hostSet))
	for h := range hostSet {
		hosts = append(hosts, h)
	}
	type osrow struct{ name, id, ver string }
	hostSrc := map[string][2]string{}
	if err := inChunks(hosts, func(args []any, ph string) error {
		rows, err := queryAll(ctx, s.db, `SELECT name,os_id,os_version FROM hosts WHERE name IN (`+ph+`)`,
			func(r *sql.Rows, o *osrow) error { return r.Scan(&o.name, &o.id, &o.ver) }, args...)
		for _, o := range rows {
			if src, rel := vendorOf(o.id, o.ver); src != "" {
				hostSrc[o.name] = [2]string{src, rel}
			}
		}
		return err
	}); err != nil {
		return nil, err
	}
	byRel := map[[2]string]map[string]bool{}
	for _, f := range fs {
		sr, ok := hostSrc[f.Host]
		if !ok {
			continue
		}
		if byRel[sr] == nil {
			byRel[sr] = map[string]bool{}
		}
		byRel[sr][f.VulnID] = true
	}
	type vkey struct{ src, rel, cve, pkg string }
	found := map[vkey]VendorVerdict{}
	for sr, set := range byRel {
		cves := make([]string, 0, len(set))
		for c := range set {
			cves = append(cves, c)
		}
		if err := inChunks(cves, func(args []any, ph string) error {
			rows, err := queryAll(ctx, s.db, `SELECT source,release,pkg,cve,verdict,raw_state,note,url FROM vendor_verdicts WHERE source=? AND release=? AND cve IN (`+ph+`)`,
				func(r *sql.Rows, v *VendorVerdict) error {
					return r.Scan(&v.Source, &v.Release, &v.Pkg, &v.CVE, &v.Verdict, &v.RawState, &v.Note, &v.URL)
				}, append([]any{sr[0], sr[1]}, args...)...)
			for _, v := range rows {
				found[vkey{v.Source, v.Release, v.CVE, v.Pkg}] = v
			}
			return err
		}); err != nil {
			return nil, err
		}
	}
	if len(found) == 0 {
		return out, nil
	}
	for _, f := range fs {
		sr, ok := hostSrc[f.Host]
		if !ok {
			continue
		}
		for _, p := range []string{f.SourceName, f.Pkg} {
			if p == "" {
				continue
			}
			if v, ok := found[vkey{sr[0], sr[1], f.VulnID, p}]; ok {
				out[VerdictKeyOf(f)] = v
				break
			}
		}
	}
	return out, nil
}

// VerdictsOfScoped is VerdictsOf for findings of hosts the scope can see: a
// finding of any other host is ignored (defense in depth; the callers pass
// findings from scoped queries anyway).
func (s *Store) VerdictsOfScoped(ctx context.Context, sc Scope, fs []Finding) (map[VerdictKey]VendorVerdict, error) {
	vis := map[string]bool{}
	var keep []Finding
	for _, f := range fs {
		ok, seen := vis[f.Host]
		if !seen {
			var err error
			if ok, err = s.hostVisible(ctx, sc, f.Host); err != nil {
				return nil, err
			}
			vis[f.Host] = ok
		}
		if ok {
			keep = append(keep, f)
		}
	}
	return s.VerdictsOf(ctx, keep)
}
