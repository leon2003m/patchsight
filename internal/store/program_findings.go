package store

import (
	"context"
	"database/sql"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"patchsight/internal/inventory"
)

// Open CVEs of detected programs: covered software modules and confirmed software. Their findings are the NVD match of a
// mirror asset (asset_findings), so they are in no host rollup. The host list, the host page, /vulns and the status API add
// them from here, as a part of their own.

// Total is the sum over all severities.
func (v Severities) Total() int { return v.Critical + v.High + v.Medium + v.Low + v.Unknown }

// programLinks is the CTE "links": which mirror asset is on which host. eco, pkg and installed name the package of the
// vulnerability scan for the same program ("" = none): a CVE that the scan reports for it is counted there, not here.
// A host with an unknown lang list keeps the programs it had last (module_asset_hosts).
const programLinks = `WITH links(host, asset_id, eco, pkg, installed) AS (
 SELECT l.host, ` + moduleAssetSQL + `, l.ecosystem, l.name, l.version FROM lang_packages l JOIN hosts h ON h.name=l.host WHERE ` + nvdModuleRow + ` AND l.cpe_vendor<>''
 UNION SELECT m.host, m.asset_id, '', '', '' FROM module_asset_hosts m JOIN hosts h ON h.name=m.host AND h.lang_state<>'ok'
 UNION SELECT u.host, '` + unmanagedAssetPrefix + `'||c.id, '', '', '' FROM unmanaged_confirmations c CROSS JOIN unmanaged_all u ON ` + confCovers + ` AND c.id=(` + confPickSQL + `)
) `

// programCounts returns the open CVEs of the detected programs per host: one for each CVE and program version. A finding
// that a valid asset review silences is left out.
func (s *Store) programCounts(ctx context.Context, sc Scope) (map[string]Severities, error) {
	type row struct {
		key             [3]string // host, program version, CVE
		asset, severity string
	}
	if ok, err := s.queryPositive(ctx, `SELECT EXISTS (SELECT 1 FROM asset_findings)`); err != nil || !ok {
		return nil, err
	}
	rows, err := queryAll(ctx, s.q(), programLinks+`SELECT DISTINCT k.host, a.id, a.cpe_vendor||':'||a.cpe_product||'@'||a.version, f.vuln_id, f.severity
FROM links k JOIN assets a ON a.id=k.asset_id JOIN asset_findings f ON f.asset_id=a.id
WHERE `+sc.cond("k.host", "?1")+` AND f.state IN ('affected','assess')
 AND NOT EXISTS (SELECT 1 FROM findings d WHERE d.host=k.host AND d.ecosystem=k.eco AND d.pkg=k.pkg AND d.installed=k.installed AND d.vuln_id=f.vuln_id)
ORDER BY k.host, a.id, f.vuln_id`,
		func(r *sql.Rows, v *row) error {
			return r.Scan(&v.key[0], &v.asset, &v.key[1], &v.key[2], &v.severity)
		}, sc.with(sc.json())...)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	silenced, err := s.silencedAssetCVEs(ctx, sc)
	if err != nil {
		return nil, err
	}
	rank := map[[3]string]int{} // host, program version, CVE -> most severe rank
	for _, r := range rows {
		if silenced[[2]string{r.asset, r.key[2]}] {
			continue
		}
		n := slices.Index(severityNames, strings.ToUpper(r.severity))
		if n < 0 {
			n = len(severityNames) - 1
		}
		if old, ok := rank[r.key]; !ok || n < old {
			rank[r.key] = n
		}
	}
	out := map[string]Severities{}
	for k, n := range rank {
		v := out[k[0]]
		v.Add(severityNames[n], 1)
		out[k[0]] = v
	}
	return out, nil
}

// silencedAssetCVEs returns the (asset, CVE) pairs that a valid review quiets: the newest review says not affected or
// mitigated and the feed entries are the ones the reviewer saw (assetfeed.ApplyReviews is the same rule).
func (s *Store) silencedAssetCVEs(ctx context.Context, sc Scope) (map[[2]string]bool, error) {
	// s.q(), not LatestAssetReviewsScoped: the caller may hold the one connection in a read transaction
	reviews, err := queryAll(ctx, s.q(), `SELECT `+reviewCols+` FROM asset_reviews r JOIN assets a ON a.id=r.asset_id
WHERE `+assetScopeSQL("a.tenant_id", "?1")+` AND r.id IN (SELECT MAX(id) FROM asset_reviews GROUP BY asset_id, vuln_id)`, scanReview, sc.json())
	if err != nil {
		return nil, err
	}
	out := map[[2]string]bool{}
	for _, r := range reviews {
		if r.VulnID == "" || (r.Verdict != ReviewNotAffected && r.Verdict != ReviewMitigated) {
			continue
		}
		fs, err := queryAll(ctx, s.q(), `SELECT source, feed_hash FROM asset_findings WHERE asset_id=?1 AND vuln_id=?2 ORDER BY source`,
			func(x *sql.Rows, f *AssetFinding) error { return x.Scan(&f.Source, &f.FeedHash) }, r.AssetID, r.VulnID)
		if err != nil {
			return nil, err
		}
		if len(fs) > 0 && CombineFeedHash(fs) == r.FeedHash {
			out[[2]string{r.AssetID, r.VulnID}] = true
		}
	}
	return out, nil
}

// ProgramCVEsScoped is the sum of programCounts over the hosts in sc (one host when host is not "").
func (s *Store) ProgramCVEsScoped(ctx context.Context, sc Scope, host string) (int, error) {
	by, err := s.programCounts(ctx, sc)
	n := 0
	for h, v := range by {
		if host == "" || h == host {
			n += v.Total()
		}
	}
	return n, err
}

// ProgramMatch is one place where the NVD product match reports a CVE: a software module, a confirmed program, a firmware
// component or an external asset.
type ProgramMatch struct {
	// Kind is the text of the kind, Name the program and version, Where the host and path ("" for an external asset).
	Kind, Name, Where string
	// URL is the page of the match.
	URL                     string
	State, Severity, Source string
	Reason                  string
	// Reviewed: a valid asset review quiets the CVE. Open: state affected or assess and not reviewed.
	Reviewed, Open bool
}

// CVEProgramMatchesScoped lists where the NVD product match reports the CVE id in sc.
func (s *Store) CVEProgramMatchesScoped(ctx context.Context, sc Scope, id string) ([]ProgramMatch, error) {
	type row struct {
		asset, version string
		m              ProgramMatch
	}
	rows, err := queryAll(ctx, s.q(), `SELECT a.id, a.name, a.version, f.source, f.state, f.severity, f.reason
FROM asset_findings f JOIN assets a ON a.id=f.asset_id WHERE f.vuln_id=?1 AND `+assetScopeSQL("a.tenant_id", "?2")+`
ORDER BY a.name, a.id, CASE f.state WHEN 'affected' THEN 0 WHEN 'assess' THEN 1 ELSE 2 END, f.source`,
		func(r *sql.Rows, v *row) error {
			return r.Scan(&v.asset, &v.m.Name, &v.version, &v.m.Source, &v.m.State, &v.m.Severity, &v.m.Reason)
		}, id, sc.json())
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	silenced, err := s.silencedAssetCVEs(ctx, sc)
	if err != nil {
		return nil, err
	}
	var out []ProgramMatch
	seen := map[string]bool{}
	for _, r := range rows {
		if seen[r.asset] { // the first row of an asset has its worst state
			continue
		}
		seen[r.asset] = true
		m := r.m
		m.Name = strings.TrimSpace(m.Name + " " + r.version)
		m.Reviewed = silenced[[2]string{r.asset, id}]
		m.Open = !m.Reviewed && (m.State == AssetAffected || m.State == AssetAssess)
		switch {
		case IsModuleAsset(r.asset):
			places, err := s.modulePlaces(ctx, sc, r.asset)
			if err != nil {
				return nil, err
			}
			for _, p := range places {
				x := m
				x.Kind, x.Where, x.URL = "Software module", p[0], p[1]
				out = append(out, x)
			}
			continue
		case IsUnmanagedAsset(r.asset):
			cid, err := strconv.ParseInt(strings.TrimPrefix(r.asset, unmanagedAssetPrefix), 10, 64)
			if err != nil {
				continue
			}
			c, ok, err := s.GetUnmanagedConfirmationScoped(ctx, sc, cid)
			if err != nil {
				return nil, err
			}
			if !ok {
				continue
			}
			m.Kind, m.Where, m.URL = "Confirmed software", strings.TrimSpace(c.Host+" "+c.Path), "/confirmations/"+strconv.FormatInt(cid, 10)
		case IsFirmwareAsset(r.asset):
			m.Kind, m.URL = "Firmware", "/firmware/matching"
		default:
			m.Kind, m.URL = "External asset", "/assets/"+r.asset
		}
		out = append(out, m)
	}
	return out, nil
}

// modulePlaces returns where the module asset id is, as (text, link) pairs: one for each program path of a host in sc, and
// one for each host whose lang list is not current now but had it last.
func (s *Store) modulePlaces(ctx context.Context, sc Scope, assetID string) ([][2]string, error) {
	type row struct{ host, path, eco string }
	rows, err := queryAll(ctx, s.q(), `SELECT l.host, l.path, l.ecosystem FROM lang_packages l JOIN hosts h ON h.name=l.host
WHERE `+nvdModuleRow+` AND l.cpe_vendor<>'' AND `+moduleAssetSQL+`=?2 AND `+sc.cond("l.host", "?1")+`
UNION SELECT m.host, '', '' FROM module_asset_hosts m JOIN hosts h ON h.name=m.host AND h.lang_state<>'ok' WHERE m.asset_id=?2 AND `+sc.cond("m.host", "?1")+`
ORDER BY 1, 2`, func(r *sql.Rows, v *row) error { return r.Scan(&v.host, &v.path, &v.eco) }, sc.with(sc.json(), assetID)...)
	if err != nil {
		return nil, err
	}
	out := make([][2]string, 0, len(rows))
	for _, r := range rows {
		if r.path == "" {
			out = append(out, [2]string{r.host + " (language inventory not current)", "/hosts/" + url.PathEscape(r.host) + "/software"})
			continue
		}
		source := ModSourceGoMain
		if r.eco == inventory.EcoProbe {
			source = ModSourceProbe
		}
		out = append(out, [2]string{r.host + " " + r.path, "/module?" + url.Values{"host": {r.host}, "path": {r.path}, "source": {source}}.Encode()})
	}
	return out, nil
}
