package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

// Asset finding states. info raises no alert; affected and assess do.
const (
	AssetAffected = "affected"
	AssetAssess   = "assess"
	AssetInfo     = "info"
)

// AssetFinding is one CVE on one external asset, from one source (nvd or kev).
type AssetFinding struct {
	AssetID, VulnID, Source string
	State, Severity         string
	KEV                     bool
	Reason                  string
	FirstSeen, LastSeen     string
	// FeedHash is a hash of the feed entry (and the version) the finding was
	// computed from. A review stores it; when it changes, the review no longer
	// silences the CVE.
	FeedHash string
}

// NVDRow is the cached NVD data of one CVE for one CPE key (part:vendor:product).
// Configs is a JSON list of the vulnerable version ranges for that product.
// CVSS is -1 when NVD has no score.
type NVDRow struct {
	CVE      string
	CVSS     float64
	Configs  string
	Modified string
	// NoConfig: the entry carried no configuration data, Configs is a placeholder that cannot replace known ranges.
	NoConfig bool
}

// addRanges returns the cached ranges plus those of an incomplete entry that are not among them: what is known stays,
// and a range the entry did name is added. The "unreadable" placeholder is left out.
func addRanges(cached, incomplete string) string {
	var have, add []json.RawMessage
	if json.Unmarshal([]byte(cached), &have) != nil || json.Unmarshal([]byte(incomplete), &add) != nil {
		return cached
	}
	seen := map[string]bool{`{"bad":true}`: true}
	for _, r := range have {
		seen[string(r)] = true
	}
	n := len(have)
	for _, r := range add {
		if !seen[string(r)] {
			seen[string(r)] = true
			have = append(have, r)
		}
	}
	if len(have) == n {
		return cached
	}
	b, err := json.Marshal(have)
	if err != nil {
		return cached
	}
	return string(b)
}

// FeedPrefixCSAF starts the feed_state name of a CSAF provider feed.
const FeedPrefixCSAF = "csaf:"

// FeedPrefixNVD starts the feed_state name of an NVD feed (one per CPE key).
const FeedPrefixNVD = "nvd:"

// ReplaceAssetFindings makes the findings of one asset equal to fs. A row that
// stays keeps its first_seen; last_seen is refreshed at most once an hour for
// an unchanged row, so a quiet database stays quiet. One transaction.
func (s *Store) ReplaceAssetFindings(ctx context.Context, assetID string, fs []AssetFinding) error {
	return s.replaceAssetFindings(ctx, AssetRow{ID: assetID}, fs, false)
}

// SaveMatchedAssetFindings commits a completed match, even when it found no CVEs.
// Clearing a vanished confirmation via ReplaceAssetFindings is not a match. The result of a module or confirmation
// asset that was edited or removed while the matcher ran is dropped.
func (s *Store) SaveMatchedAssetFindings(ctx context.Context, a AssetRow, fs []AssetFinding) error {
	return s.replaceAssetFindings(ctx, a, fs, true)
}

func (s *Store) replaceAssetFindings(ctx context.Context, a AssetRow, fs []AssetFinding, match bool) error {
	assetID := a.ID
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if match && (IsModuleAsset(assetID) || IsUnmanagedAsset(assetID)) {
		var same bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM assets WHERE id=?1 AND version=?2 AND cpe_vendor=?3 AND cpe_product=?4)`,
			assetID, a.Version, a.CPEVendor, a.CPEProduct).Scan(&same); err != nil || !same {
			return err
		}
	}
	now := s.now().UTC()
	nowS := now.Format(time.RFC3339Nano)
	old := map[string]AssetFinding{}
	rows, err := tx.QueryContext(ctx, `SELECT vuln_id, source, state, severity, kev, reason, first_seen, last_seen, feed_hash FROM asset_findings WHERE asset_id=?1`, assetID)
	if err != nil {
		return err
	}
	defer rows.Close() // every return path; the early Close frees the single pool connection
	for rows.Next() {
		var f AssetFinding
		if err := rows.Scan(&f.VulnID, &f.Source, &f.State, &f.Severity, &f.KEV, &f.Reason, &f.FirstSeen, &f.LastSeen, &f.FeedHash); err != nil {
			_ = rows.Close()
			return err
		}
		old[f.VulnID+"\x00"+f.Source] = f
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return err
	}
	keep := map[string]bool{}
	for _, f := range fs {
		k := f.VulnID + "\x00" + f.Source
		keep[k] = true
		o, had := old[k]
		switch {
		case !had:
			if err = queueFindingEvent(ctx, tx, assetID, f, nowS); err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, `INSERT INTO asset_findings(asset_id,vuln_id,source,state,severity,kev,reason,first_seen,last_seen,feed_hash) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?8,?9)`,
				assetID, f.VulnID, f.Source, f.State, f.Severity, f.KEV, f.Reason, nowS, f.FeedHash)
		case o.State != f.State || o.Severity != f.Severity || o.KEV != f.KEV || o.Reason != f.Reason || o.FeedHash != f.FeedHash:
			if err = queueFindingEvent(ctx, tx, assetID, f, nowS); err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, `UPDATE asset_findings SET state=?4,severity=?5,kev=?6,reason=?7,last_seen=?8,feed_hash=?9 WHERE asset_id=?1 AND vuln_id=?2 AND source=?3`,
				assetID, f.VulnID, f.Source, f.State, f.Severity, f.KEV, f.Reason, nowS, f.FeedHash)
		default:
			if t, perr := time.Parse(time.RFC3339Nano, o.LastSeen); perr != nil || now.Sub(t) > time.Hour {
				_, err = tx.ExecContext(ctx, `UPDATE asset_findings SET last_seen=?4 WHERE asset_id=?1 AND vuln_id=?2 AND source=?3`, assetID, f.VulnID, f.Source, nowS)
			}
		}
		if err != nil {
			return err
		}
	}
	for k, o := range old {
		if !keep[k] {
			if _, err := tx.ExecContext(ctx, `DELETE FROM asset_findings WHERE asset_id=?1 AND vuln_id=?2 AND source=?3`, assetID, o.VulnID, o.Source); err != nil {
				return err
			}
		}
	}
	if IsModuleAsset(assetID) || IsUnmanagedAsset(assetID) || IsFirmwareAsset(assetID) {
		// A confirmation can be edited while the matcher runs. Only certify the input it saw.
		const matched = `version<>'' AND version=?2 AND cpe_vendor=?3 AND cpe_product=?4`
		res, err := tx.ExecContext(ctx, `UPDATE assets SET nvd_matched=(`+matched+`)
WHERE id=?1 AND nvd_matched<>(`+matched+`)`, assetID, a.Version, a.CPEVendor, a.CPEProduct)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n > 0 && IsUnmanagedAsset(assetID) { // the confirmation now counts as covered, or stops doing so
			cs, err := queryAllTx(ctx, tx, `SELECT `+confCols+` FROM unmanaged_confirmations c WHERE '`+unmanagedAssetPrefix+`'||c.id=?1`,
				func(r *sql.Rows, c *UnmanagedConfirmation) error { return r.Scan(c.baseDest()...) }, assetID)
			if err != nil {
				return err
			}
			for _, c := range cs {
				if err := s.refreshConfRollupsTx(ctx, tx, c.TenantID, c.Host, c.Kind, c.Path); err != nil {
					return err
				}
			}
		}
	}
	return tx.Commit()
}

// ListAssetFindingsScoped returns the findings of the assets in sc, ordered by
// asset, state (affected, assess, info), then CVE id. The scope is applied to
// the asset's tenant in SQL.
func (s *Store) ListAssetFindingsScoped(ctx context.Context, sc Scope) ([]AssetFinding, error) {
	return queryAll(ctx, s.db, `
SELECT f.asset_id, f.vuln_id, f.source, f.state, f.severity, f.kev, f.reason, f.first_seen, f.last_seen, f.feed_hash
FROM asset_findings f JOIN assets a ON a.id=f.asset_id
WHERE (?1='`+allJSON+`' OR a.tenant_id IN (SELECT value FROM json_each(?1)))
ORDER BY f.asset_id,
  CASE f.state WHEN 'affected' THEN 0 WHEN 'assess' THEN 1 ELSE 2 END, f.vuln_id, f.source`,
		func(r *sql.Rows, f *AssetFinding) error {
			return r.Scan(&f.AssetID, &f.VulnID, &f.Source, &f.State, &f.Severity, &f.KEV, &f.Reason, &f.FirstSeen, &f.LastSeen, &f.FeedHash)
		}, sc.json())
}

// ListKEV returns the whole KEV catalogue (about 1,500 rows).
func (s *Store) ListKEV(ctx context.Context) ([]KEVRow, error) {
	return queryAll(ctx, s.db, `SELECT cve,date_added,ransomware,vendor_project,product FROM kev ORDER BY cve`,
		func(r *sql.Rows, k *KEVRow) error {
			return r.Scan(&k.CVE, &k.DateAdded, &k.Ransomware, &k.Vendor, &k.Product)
		})
}

// ListNVD returns the cached NVD rows of one CPE key.
func (s *Store) ListNVD(ctx context.Context, cpeKey string) ([]NVDRow, error) {
	return queryAll(ctx, s.db, `SELECT cve,cvss,configs,modified FROM nvd_cves WHERE cpe_key=? ORDER BY cve`,
		func(r *sql.Rows, n *NVDRow) error { return r.Scan(&n.CVE, &n.CVSS, &n.Configs, &n.Modified) }, cpeKey)
}

// SaveNVD stores the result of one successful NVD fetch for a CPE key and
// records the success, in one transaction. replace drops the key's old rows
// first (a full fetch); otherwise the rows are merged by CVE (an incremental
// fetch). On any error the old data stays.
func (s *Store) SaveNVD(ctx context.Context, cpeKey string, rows []NVDRow, replace bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	rows = slices.Clone(rows)
	// An entry without configuration data keeps the ranges that are known. One read for all of them.
	var noConfig []string
	for _, r := range rows {
		if r.NoConfig {
			noConfig = append(noConfig, r.CVE)
		}
	}
	if len(noConfig) > 0 {
		ids, err := json.Marshal(noConfig)
		if err != nil {
			return err
		}
		type known struct {
			cve, configs string
			cvss         float64
		}
		ks, err := queryAllTx(ctx, tx, `SELECT cve, configs, cvss FROM nvd_cves WHERE cpe_key=?1 AND cve IN (SELECT value FROM json_each(?2))`,
			func(r *sql.Rows, k *known) error { return r.Scan(&k.cve, &k.configs, &k.cvss) }, cpeKey, string(ids))
		if err != nil {
			return err
		}
		byCVE := make(map[string]known, len(ks))
		for _, k := range ks {
			byCVE[k.cve] = k
		}
		for i := range rows {
			if k, ok := byCVE[rows[i].CVE]; ok && rows[i].NoConfig && k.configs != "[]" {
				rows[i].Configs = addRanges(k.configs, rows[i].Configs)
				if rows[i].CVSS < 0 {
					rows[i].CVSS = k.cvss
				}
			}
		}
	}
	if replace {
		if len(rows) == 0 {
			// An empty result cannot be told from a broken mirror: it never replaces cached CVEs.
			var cached bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM nvd_cves WHERE cpe_key=?)`, cpeKey).Scan(&cached); err != nil {
				return err
			}
			if cached {
				return errors.New("nvd: a full fetch returned no CVE although some are cached; the cached data stays")
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM nvd_cves WHERE cpe_key=?`, cpeKey); err != nil {
			return err
		}
	}
	for _, r := range rows {
		if _, err := tx.ExecContext(ctx, `INSERT INTO nvd_cves(cpe_key,cve,cvss,configs,modified) VALUES(?1,?2,?3,?4,?5)
ON CONFLICT(cpe_key,cve) DO UPDATE SET cvss=excluded.cvss, configs=excluded.configs, modified=excluded.modified
WHERE cvss IS NOT excluded.cvss OR configs IS NOT excluded.configs OR modified IS NOT excluded.modified`,
			cpeKey, r.CVE, r.CVSS, r.Configs, r.Modified); err != nil {
			return err
		}
	}
	now := s.ts()
	if _, err := tx.ExecContext(ctx, `INSERT INTO feed_state(name,last_try,last_ok,ok,error) VALUES(?1,?2,?2,1,'')
ON CONFLICT(name) DO UPDATE SET last_try=excluded.last_try, last_ok=excluded.last_ok, ok=1, error=''`, FeedPrefixNVD+cpeKey, now); err != nil {
		return err
	}
	// A successful download changes the input, even if the next match is cancelled.
	// instr is the cheap pre-filter of the JSON expansion: the key is in cpes as a quoted string.
	quoted, err := json.Marshal(cpeKey)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE third_party_matches SET matched=0
WHERE matched=1 AND instr(cpes, ?2)>0 AND ?1 IN (SELECT value FROM json_each(cpes))`, cpeKey, string(quoted)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE assets SET nvd_matched=0
WHERE nvd_matched=1 AND cpe_part||':'||cpe_vendor||':'||cpe_product=?1`, cpeKey); err != nil {
		return err
	}
	if err := s.refreshConfFeedRollupsTx(ctx, tx, cpeKey); err != nil {
		return err
	}
	return tx.Commit()
}

// SaveAssetFeedFailure records a failed attempt of an asset feed. The cached
// data and the time of the last success stay.
func (s *Store) SaveAssetFeedFailure(ctx context.Context, name, msg string) error {
	msg = failureText(msg)
	_, err := s.db.ExecContext(ctx, `INSERT INTO feed_state(name,last_try,ok,error) VALUES(?1,?2,0,?3)
ON CONFLICT(name) DO UPDATE SET last_try=excluded.last_try, ok=0, error=excluded.error`, name, s.ts(), msg)
	return err
}

// AssetFeedStates returns the state of the feeds the assets in sc use, by name:
// "kev" (from the exploit feed state; its data date is the catalogue release)
// and "nvd:<cpe key>" (data date = date of the last success). A KEV catalogue
// stored before vendor names were kept counts as never fetched (LastOK empty),
// so it cannot make an asset look checked.
func (s *Store) AssetFeedStates(ctx context.Context, sc Scope) (map[string]FeedState, error) {
	// Only the feeds of the assets in scope: an NVD feed name carries a product
	// name that belongs to another tenant's asset.
	assets, err := s.ListAssetsScoped(ctx, sc)
	if err != nil {
		return nil, err
	}
	mine := map[string]bool{FeedKEV: true}
	for _, a := range assets {
		part := a.CPEPart
		if part == "" {
			part = "a"
		}
		mine[FeedPrefixNVD+part+":"+a.CPEVendor+":"+a.CPEProduct] = true
		for _, n := range a.CSAF {
			mine[FeedPrefixCSAF+n] = true
		}
	}
	all, err := s.assetFeedStates(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]FeedState{}
	for k, v := range all {
		if mine[k] {
			out[k] = v
		}
	}
	return out, nil
}

// AllFeedStates is the state of every asset feed, for the fetch loop (it also fetches products that no asset
// names, see internal/assetfeed/thirdparty.go). Never show it to a user: a feed name carries a product name.
func (s *Store) AllFeedStates(ctx context.Context) (map[string]FeedState, error) {
	return s.assetFeedStates(ctx)
}

func (s *Store) assetFeedStates(ctx context.Context) (map[string]FeedState, error) {
	out := map[string]FeedState{}
	rows, err := queryAll(ctx, s.db, `SELECT name,last_try,last_ok,error FROM feed_state`,
		func(r *sql.Rows, f *FeedState) error { return r.Scan(&f.Feed, &f.LastTry, &f.LastOK, &f.Error) })
	if err != nil {
		return nil, err
	}
	for _, f := range rows {
		if len(f.LastOK) >= 10 {
			f.DataDate = f.LastOK[:10]
		}
		out[f.Feed] = f
	}
	exp, err := s.FeedStates(ctx)
	if err != nil {
		return nil, err
	}
	if k, ok := exp[FeedKEV]; ok {
		var named int
		if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM kev WHERE vendor_project<>''`).Scan(&named); err != nil {
			return nil, err
		}
		if named == 0 {
			k.LastOK = ""
			k.Error = "the catalogue has no vendor names yet; waiting for the next download"
		}
		out[FeedKEV] = k
	}
	return out, nil
}

// CSAFDoc is one cached CSAF document of a provider. Data is a JSON list of the
// matches for the assets ("" = none).
type CSAFDoc struct {
	Provider, Path, Modified, Scope, Data string
}

// ListCSAFDocs returns the cached documents of one provider.
func (s *Store) ListCSAFDocs(ctx context.Context, provider string) ([]CSAFDoc, error) {
	return queryAll(ctx, s.db, `SELECT provider,path,modified,scope,data FROM csaf_docs WHERE provider=? ORDER BY path`,
		func(r *sql.Rows, d *CSAFDoc) error {
			return r.Scan(&d.Provider, &d.Path, &d.Modified, &d.Scope, &d.Data)
		}, provider)
}

// SaveCSAF stores documents of one provider in one transaction and drops the
// cached documents that are not in keep (the paths the provider still lists).
// complete records a success for the feed; otherwise msg is recorded as the
// failure (the documents saved so far stay, the last success time does not move).
func (s *Store) SaveCSAF(ctx context.Context, provider string, docs []CSAFDoc, keep []string, complete bool, msg string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, d := range docs {
		if _, err := tx.ExecContext(ctx, `INSERT INTO csaf_docs(provider,path,modified,scope,data) VALUES(?1,?2,?3,?4,?5)
ON CONFLICT(provider,path) DO UPDATE SET modified=excluded.modified, scope=excluded.scope, data=excluded.data`,
			provider, d.Path, d.Modified, d.Scope, d.Data); err != nil {
			return err
		}
	}
	if keep != nil {
		listed := map[string]bool{}
		for _, k := range keep {
			listed[k] = true
		}
		old, err := tx.QueryContext(ctx, `SELECT path FROM csaf_docs WHERE provider=?`, provider)
		if err != nil {
			return err
		}
		defer old.Close() // every return path; the early Close frees the single pool connection
		var drop []string
		for old.Next() {
			var p string
			if err := old.Scan(&p); err != nil {
				_ = old.Close()
				return err
			}
			if !listed[p] {
				drop = append(drop, p)
			}
		}
		err = old.Err()
		_ = old.Close()
		if err != nil {
			return err
		}
		for _, p := range drop {
			if _, err := tx.ExecContext(ctx, `DELETE FROM csaf_docs WHERE provider=?1 AND path=?2`, provider, p); err != nil {
				return err
			}
		}
	}
	now := s.ts()
	name := FeedPrefixCSAF + provider
	if complete {
		_, err = tx.ExecContext(ctx, `INSERT INTO feed_state(name,last_try,last_ok,ok,error) VALUES(?1,?2,?2,1,'')
ON CONFLICT(name) DO UPDATE SET last_try=excluded.last_try, last_ok=excluded.last_ok, ok=1, error=''`, name, now)
	} else {
		if len(msg) > 300 {
			msg = strings.ToValidUTF8(msg[:300], "?")
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO feed_state(name,last_try,ok,error) VALUES(?1,?2,0,?3)
ON CONFLICT(name) DO UPDATE SET last_try=excluded.last_try, ok=0, error=excluded.error`, name, now, msg)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}
