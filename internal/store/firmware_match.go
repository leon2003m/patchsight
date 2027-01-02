package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	"patchsight/internal/fwmatch"
	"patchsight/internal/inventory"
)

// Firmware CVE matching (docs/FIRMWARE.md, "Matching to CVEs"). A firmware component is matched to a CPE
// (PatchSight's guess for a system BIOS of a known vendor, or an admin's statement for any component model).
// The CPE and the firmware version go to the external-asset matcher through a mirror asset of kind 'firmware',
// one for each tenant, CPE and version, so there is one matcher for assets, confirmed unmanaged software and firmware.

// FirmwareAssetKind is the kind of the asset rows that mirror firmware components.
const FirmwareAssetKind = "firmware"

const firmwareAssetPrefix = "firmware:"

// IsFirmwareAsset reports whether an asset id belongs to a firmware mirror asset. A colon cannot occur in an
// id of the assets file.
func IsFirmwareAsset(id string) bool { return strings.HasPrefix(id, firmwareAssetPrefix) }

// ErrNoFirmwareModel is returned when a statement names a component model that no host in scope reports.
var ErrNoFirmwareModel = errors.New("no such firmware model")

// Match status of a component.
const (
	FirmwareMatched    = "matched"    // CPE known and its NVD data was fetched: covered
	FirmwareUnverified = "unverified" // a guessed CPE that NVD has no product for, or NVD data not fetched yet: not covered
	FirmwareNoCPE      = "no-cpe"     // no CPE: not covered
)

// FirmwareAssetID is the id of the mirror asset of a tenant, CPE and firmware version.
func FirmwareAssetID(tenant, part, vendor, product, version string) string {
	return firmwareAssetPrefix + tenant + "/" + part + ":" + vendor + ":" + product + "@" + version
}

// matchVendor is the vendor that a CPE is matched on: the system maker for a BIOS (the BIOS vendor field is the
// firmware author, for example AMI), the component vendor for everything else.
func matchVendor(it FirmwareRow, sysVendor string) string {
	if it.Kind == inventory.FirmwareBIOS {
		return sysVendor
	}
	return it.Vendor
}

type fwMatchRow struct {
	Host, Kind, ItemID, Tenant, MVendor, MModel, Version     string
	Part, CPEVendor, CPEProduct, Origin, Confidence, AssetID string
}

func (r fwMatchRow) key() string { return r.Host + "\x00" + r.Kind + "\x00" + r.ItemID }

// SyncFirmwareMatches makes firmware_matches and the firmware mirror assets equal to the current firmware
// components and the admin statements. enabled=false removes both. Only changed rows are written, so a
// round with no change writes nothing.
func (s *Store) SyncFirmwareMatches(ctx context.Context, enabled bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := s.syncFirmwareMatchesTx(ctx, tx, enabled); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) syncFirmwareMatchesTx(ctx context.Context, tx *sql.Tx, enabled bool) error {
	desired := map[string]fwMatchRow{}
	assets := map[string]fwMatchRow{} // by asset id
	if enabled {
		type ov struct{ part, vendor, product string }
		ovs := map[string]ov{}
		rows, err := queryAllTx(ctx, tx, `SELECT tenant_id, kind, vendor, model, cpe_part, cpe_vendor, cpe_product FROM firmware_cpe_overrides`,
			func(r *sql.Rows, v *[7]string) error { return r.Scan(&v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6]) })
		if err != nil {
			return err
		}
		for _, o := range rows {
			ovs[strings.Join([]string{o[0], o[1], strings.ToLower(o[2]), strings.ToLower(o[3])}, "\x00")] = ov{o[4], o[5], o[6]}
		}
		type item struct {
			FirmwareRow
			tenant, sysVendor string
		}
		items, err := queryAllTx(ctx, tx, `SELECT `+firmwareCols+`, COALESCE(h.tenant_id,''), f.sys_vendor
FROM firmware_items i JOIN firmware_hosts f ON f.host=i.host AND f.status='ok' JOIN hosts h ON h.name=i.host`,
			func(r *sql.Rows, v *item) error {
				return r.Scan(&v.Host, &v.Kind, &v.ID, &v.Name, &v.Vendor, &v.Model, &v.Version, &v.Date, &v.Source, &v.GUIDs, &v.FirstSeen, &v.LastSeen, &v.tenant, &v.sysVendor)
			})
		if err != nil {
			return err
		}
		for _, it := range items {
			m := fwMatchRow{Host: it.Host, Kind: it.Kind, ItemID: it.ID, Tenant: it.tenant, MVendor: matchVendor(it.FirmwareRow, it.sysVendor), MModel: it.Model, Version: it.Version}
			if o, ok := ovs[strings.Join([]string{m.Tenant, m.Kind, strings.ToLower(m.MVendor), strings.ToLower(m.MModel)}, "\x00")]; ok {
				m.Part, m.CPEVendor, m.CPEProduct, m.Origin, m.Confidence = o.part, o.vendor, o.product, fwmatch.OriginConfirmed, fwmatch.Confirmed
			} else if it.Kind == inventory.FirmwareBIOS {
				if g, ok := fwmatch.GuessBIOS(m.MVendor, m.MModel); ok {
					m.Part, m.CPEVendor, m.CPEProduct, m.Origin, m.Confidence = g.Part, g.Vendor, g.Product, fwmatch.OriginAuto, g.Confidence
				}
			}
			if m.CPEVendor != "" {
				m.AssetID = FirmwareAssetID(m.Tenant, m.Part, m.CPEVendor, m.CPEProduct, m.Version)
				assets[m.AssetID] = m
			}
			desired[m.key()] = m
		}
	}
	// Components.
	old, err := queryAllTx(ctx, tx, `SELECT host, kind, item_id, tenant_id, mvendor, mmodel, version, cpe_part, cpe_vendor, cpe_product, origin, confidence, asset_id FROM firmware_matches`,
		func(r *sql.Rows, v *fwMatchRow) error {
			return r.Scan(&v.Host, &v.Kind, &v.ItemID, &v.Tenant, &v.MVendor, &v.MModel, &v.Version, &v.Part, &v.CPEVendor, &v.CPEProduct, &v.Origin, &v.Confidence, &v.AssetID)
		})
	if err != nil {
		return err
	}
	oldBy := make(map[string]fwMatchRow, len(old))
	for _, o := range old {
		oldBy[o.key()] = o
		if _, ok := desired[o.key()]; !ok {
			if _, err := tx.ExecContext(ctx, `DELETE FROM firmware_matches WHERE host=?1 AND kind=?2 AND item_id=?3`, o.Host, o.Kind, o.ItemID); err != nil {
				return err
			}
		}
	}
	for k, d := range desired {
		if o, ok := oldBy[k]; ok && o == d {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO firmware_matches(host,kind,item_id,tenant_id,mvendor,mmodel,version,cpe_part,cpe_vendor,cpe_product,origin,confidence,asset_id)
VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)`, d.Host, d.Kind, d.ItemID, d.Tenant, d.MVendor, d.MModel, d.Version, d.Part, d.CPEVendor, d.CPEProduct, d.Origin, d.Confidence, d.AssetID); err != nil {
			return err
		}
	}
	// Mirror assets.
	have, err := queryAllTx(ctx, tx, `SELECT id FROM assets WHERE kind=?1`, func(r *sql.Rows, v *string) error { return r.Scan(v) }, FirmwareAssetKind)
	if err != nil {
		return err
	}
	haveSet := make(map[string]bool, len(have))
	for _, id := range have {
		haveSet[id] = true
		if _, ok := assets[id]; !ok {
			for _, q := range []string{`DELETE FROM assets WHERE id=?1`, `DELETE FROM asset_notified WHERE asset_id=?1`} {
				if _, err := tx.ExecContext(ctx, q, id); err != nil {
					return err
				}
			}
		}
	}
	ids := make([]string, 0, len(assets))
	for id := range assets {
		if !haveSet[id] {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	for _, id := range ids {
		m := assets[id]
		if _, err := tx.ExecContext(ctx, `INSERT INTO assets(id, tenant_id, kind, name, cpe_vendor, cpe_product, version, version_source, owner, review_days, cpe_part)
VALUES(?1,?2,?3,?4,?5,?6,?7,'config','firmware',0,?8)`,
			id, m.Tenant, FirmwareAssetKind, fmt.Sprintf("%s:%s firmware", m.CPEVendor, m.CPEProduct), m.CPEVendor, m.CPEProduct, m.Version, m.Part); err != nil {
			return err
		}
	}
	return nil
}

// FirmwareModelInput is what an admin submits: the CPE of one component model.
type FirmwareModelInput struct {
	Tenant, Kind, Vendor, Model string
	CPEPart, CPEVendor, CPEProd string
}

func (in *FirmwareModelInput) clean() error {
	in.CPEPart = strings.ToLower(strings.TrimSpace(in.CPEPart))
	in.CPEVendor, in.CPEProd = strings.ToLower(strings.TrimSpace(in.CPEVendor)), strings.ToLower(strings.TrimSpace(in.CPEProd))
	switch {
	case !slices.Contains(inventory.FirmwareKinds, in.Kind):
		return invalid("unknown component kind")
	case in.CPEPart != "o" && in.CPEPart != "h" && in.CPEPart != "a":
		return invalid("the CPE part must be o (firmware or operating system), h (hardware) or a")
	case !ValidCPEName(in.CPEVendor) || !ValidCPEName(in.CPEProd):
		return invalid("the CPE vendor and product must be lower case letters, digits, . _ ~ + % or -, without colon or space (as in NVD, for example dell:idrac9_firmware)")
	}
	return nil
}

// ConfirmFirmwareModelScoped records (or replaces) the CPE of a component model in a tenant of sc and re-matches
// at once. The model must exist in firmware_matches of that tenant, so only models that hosts report can be
// confirmed. The write is audited.
func (s *Store) ConfirmFirmwareModelScoped(ctx context.Context, sc Scope, actor string, in FirmwareModelInput) error {
	if err := in.clean(); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var vendor, model string
	err = tx.QueryRowContext(ctx, `SELECT mvendor, mmodel FROM firmware_matches WHERE tenant_id=?1 AND kind=?2 AND mvendor=?3 COLLATE NOCASE AND mmodel=?4 COLLATE NOCASE AND `+assetScopeSQL("tenant_id", "?5")+` LIMIT 1`,
		in.Tenant, in.Kind, in.Vendor, in.Model, sc.json()).Scan(&vendor, &model)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNoFirmwareModel
	}
	if err != nil {
		return err
	}
	now := s.ts()
	if _, err := tx.ExecContext(ctx, `INSERT INTO firmware_cpe_overrides(tenant_id,kind,vendor,model,cpe_part,cpe_vendor,cpe_product,confirmed_by,confirmed_at,created_by,created_at)
VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?8,?9)
ON CONFLICT(tenant_id,kind,vendor,model) DO UPDATE SET cpe_part=excluded.cpe_part, cpe_vendor=excluded.cpe_vendor, cpe_product=excluded.cpe_product, confirmed_by=excluded.confirmed_by, confirmed_at=excluded.confirmed_at`,
		in.Tenant, in.Kind, vendor, model, in.CPEPart, in.CPEVendor, in.CPEProd, actor, now); err != nil {
		return err
	}
	if err := s.syncFirmwareMatchesTx(ctx, tx, true); err != nil {
		return err
	}
	if err := s.appendAuditTx(ctx, tx, actor, "firmware_cpe_confirm", "firmware:"+in.Kind, fmt.Sprintf("tenant=%s vendor=%q model=%q cpe=%s:%s:%s", in.Tenant, vendor, model, in.CPEPart, in.CPEVendor, in.CPEProd)); err != nil {
		return err
	}
	return tx.Commit()
}

// RemoveFirmwareModelScoped deletes the statement of a component model (back to PatchSight's guess, or no CPE).
func (s *Store) RemoveFirmwareModelScoped(ctx context.Context, sc Scope, actor string, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var tenant, kind, vendor, model string
	err = tx.QueryRowContext(ctx, `SELECT tenant_id, kind, vendor, model FROM firmware_cpe_overrides WHERE id=?1 AND `+assetScopeSQL("tenant_id", "?2"), id, sc.json()).Scan(&tenant, &kind, &vendor, &model)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNoFirmwareModel
	}
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM firmware_cpe_overrides WHERE id=?1`, id); err != nil {
		return err
	}
	if err := s.syncFirmwareMatchesTx(ctx, tx, true); err != nil {
		return err
	}
	if err := s.appendAuditTx(ctx, tx, actor, "firmware_cpe_remove", "firmware:"+kind, fmt.Sprintf("tenant=%s vendor=%q model=%q", tenant, vendor, model)); err != nil {
		return err
	}
	return tx.Commit()
}

// FirmwareModel is one component model (tenant, kind, vendor, model) with its match and what it covers.
type FirmwareModel struct {
	TenantID, Kind, Vendor, Model string
	Hosts, Versions               int
	Part, CPEVendor, CPEProduct   string
	Origin, Confidence            string
	Status                        string // matched | unverified | no-cpe
	Open                          int    // CVEs in state affected or assess
	// OverrideID, ConfirmedBy and ConfirmedAt describe an admin statement. Stale: the statement names a model that no
	// host reports any more (nothing is matched through it; the row stays until an admin removes it).
	OverrideID               int64
	ConfirmedBy, ConfirmedAt string
	Stale                    bool
}

// fwPendingSQL: the match of the component m is pending (its asset exists and was not matched since the last change).
const fwPendingSQL = `EXISTS (SELECT 1 FROM assets a WHERE a.id=m.asset_id AND a.nvd_matched=0)`

// fwModelPendingSQL is fwPendingSQL for a group of components of one model.
const fwModelPendingSQL = `EXISTS (SELECT 1 FROM firmware_matches m2 JOIN assets a ON a.id=m2.asset_id AND a.nvd_matched=0
    WHERE m2.tenant_id=m.tenant_id AND m2.kind=m.kind AND m2.mvendor=m.mvendor COLLATE NOCASE AND m2.mmodel=m.mmodel COLLATE NOCASE)`

// fwStatusSQL is the SQL that gives the status of a CPE (columns part, vendor, product, origin): matched only if the
// NVD data was fetched, and, for a guess, NVD knows at least one CVE for that product name. Anything else is not covered.
func fwStatusSQL(part, vendor, product, origin, pending string) string {
	key := `'` + FeedPrefixNVD + `'||` + part + `||':'||` + vendor + `||':'||` + product
	return `CASE WHEN ` + vendor + `='' THEN '` + FirmwareNoCPE + `'
 WHEN NOT EXISTS (SELECT 1 FROM feed_state fs WHERE fs.name=` + key + ` AND ` + nvdRefreshedSQL + `) THEN '` + FirmwareUnverified + `'
 WHEN ` + pending + ` THEN '` + FirmwareUnverified + `'
 WHEN ` + origin + `<>'` + fwmatch.OriginConfirmed + `' AND NOT EXISTS (SELECT 1 FROM nvd_cves n WHERE n.cpe_key=` + part + `||':'||` + vendor + `||':'||` + product + `) THEN '` + FirmwareUnverified + `'
 ELSE '` + FirmwareMatched + `' END`
}

// ListFirmwareModelsScoped returns the component models of the tenants in sc, with the statements that no host
// uses (stale) at the end.
func (s *Store) ListFirmwareModelsScoped(ctx context.Context, sc Scope) ([]FirmwareModel, error) {
	ms, err := queryAll(ctx, s.q(), `SELECT m.tenant_id, m.kind, MIN(m.mvendor), MIN(m.mmodel), COUNT(DISTINCT m.host), COUNT(DISTINCT m.version),
  m.cpe_part, m.cpe_vendor, m.cpe_product, m.origin, m.confidence, `+fwStatusSQL("m.cpe_part", "m.cpe_vendor", "m.cpe_product", "m.origin", fwModelPendingSQL)+`,
  (SELECT COUNT(DISTINCT f.vuln_id) FROM asset_findings f WHERE f.state IN ('affected','assess') AND f.asset_id IN
    (SELECT m2.asset_id FROM firmware_matches m2 WHERE m2.tenant_id=m.tenant_id AND m2.kind=m.kind AND m2.mvendor=m.mvendor COLLATE NOCASE AND m2.mmodel=m.mmodel COLLATE NOCASE AND m2.asset_id<>''))
FROM firmware_matches m WHERE `+assetScopeSQL("m.tenant_id", "?1")+`
GROUP BY m.tenant_id, m.kind, m.mvendor COLLATE NOCASE, m.mmodel COLLATE NOCASE
ORDER BY m.kind, MIN(m.mvendor) COLLATE NOCASE, MIN(m.mmodel) COLLATE NOCASE, m.tenant_id`,
		func(r *sql.Rows, v *FirmwareModel) error {
			return r.Scan(&v.TenantID, &v.Kind, &v.Vendor, &v.Model, &v.Hosts, &v.Versions, &v.Part, &v.CPEVendor, &v.CPEProduct, &v.Origin, &v.Confidence, &v.Status, &v.Open)
		}, sc.json())
	if err != nil {
		return nil, err
	}
	ovs, err := queryAll(ctx, s.q(), `SELECT id, tenant_id, kind, vendor, model, cpe_part, cpe_vendor, cpe_product, confirmed_by, confirmed_at FROM firmware_cpe_overrides WHERE `+assetScopeSQL("tenant_id", "?1")+` ORDER BY id`,
		func(r *sql.Rows, v *FirmwareModel) error {
			return r.Scan(&v.OverrideID, &v.TenantID, &v.Kind, &v.Vendor, &v.Model, &v.Part, &v.CPEVendor, &v.CPEProduct, &v.ConfirmedBy, &v.ConfirmedAt)
		}, sc.json())
	if err != nil {
		return nil, err
	}
	for _, o := range ovs {
		found := false
		for i := range ms {
			m := &ms[i]
			if m.TenantID == o.TenantID && m.Kind == o.Kind && strings.EqualFold(m.Vendor, o.Vendor) && strings.EqualFold(m.Model, o.Model) {
				m.OverrideID, m.ConfirmedBy, m.ConfirmedAt, found = o.OverrideID, o.ConfirmedBy, o.ConfirmedAt, true
			}
		}
		if !found {
			o.Stale, o.Origin, o.Confidence, o.Status = true, fwmatch.OriginConfirmed, fwmatch.Confirmed, FirmwareNoCPE
			ms = append(ms, o)
		}
	}
	return ms, nil
}

// FirmwareCoverCounts counts the current firmware components of the hosts in sc by match status. The totals say how
// much of the firmware is covered by a CVE check: everything that is not matched is not covered.
type FirmwareCoverCounts struct{ Components, Matched, Unverified, NoCPE int }

// FirmwareMatchCoverageScoped counts components by match status for the hosts in sc.
func (s *Store) FirmwareMatchCoverageScoped(ctx context.Context, sc Scope) (FirmwareCoverCounts, error) {
	var c FirmwareCoverCounts
	err := s.q().QueryRowContext(ctx, `SELECT COUNT(*),
 COALESCE(SUM(st='`+FirmwareMatched+`'),0), COALESCE(SUM(st='`+FirmwareUnverified+`'),0), COALESCE(SUM(st='`+FirmwareNoCPE+`'),0)
FROM (SELECT `+fwStatusSQL("m.cpe_part", "m.cpe_vendor", "m.cpe_product", "m.origin", fwPendingSQL)+` AS st FROM firmware_matches m WHERE `+assetScopeSQL("m.tenant_id", "?1")+`)`, sc.json()).Scan(&c.Components, &c.Matched, &c.Unverified, &c.NoCPE)
	return c, err
}

// FirmwareHostMatch is the match of one component of a host.
type FirmwareHostMatch struct {
	Kind, ItemID                string
	Part, CPEVendor, CPEProduct string
	Origin, Confidence, Status  string
	AssetID                     string
	Findings                    []AssetFinding // open ones (affected or assess), worst first
}

// FirmwareHostMatchesScoped returns the matches of the components of a host in sc, keyed by kind and item id.
func (s *Store) FirmwareHostMatchesScoped(ctx context.Context, sc Scope, host string) (map[string]FirmwareHostMatch, error) {
	rows, err := queryAll(ctx, s.q(), `SELECT m.kind, m.item_id, m.cpe_part, m.cpe_vendor, m.cpe_product, m.origin, m.confidence, m.asset_id, `+fwStatusSQL("m.cpe_part", "m.cpe_vendor", "m.cpe_product", "m.origin", fwPendingSQL)+`
FROM firmware_matches m WHERE m.host=?1 AND `+hostScopeSQL("m.host", "?2"),
		func(r *sql.Rows, v *FirmwareHostMatch) error {
			return r.Scan(&v.Kind, &v.ItemID, &v.Part, &v.CPEVendor, &v.CPEProduct, &v.Origin, &v.Confidence, &v.AssetID, &v.Status)
		}, host, sc.json())
	if err != nil {
		return nil, err
	}
	out := make(map[string]FirmwareHostMatch, len(rows))
	cache := map[string][]AssetFinding{}
	for _, m := range rows {
		if m.AssetID != "" {
			fs, ok := cache[m.AssetID]
			if !ok {
				if fs, err = queryAll(ctx, s.q(), `SELECT f.asset_id, f.vuln_id, f.source, f.state, f.severity, f.kev, f.reason, f.first_seen, f.last_seen, f.feed_hash FROM asset_findings f
WHERE f.asset_id=?1 AND f.state IN ('affected','assess') ORDER BY CASE f.severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 ELSE 3 END, f.vuln_id, f.source`, scanConfFinding, m.AssetID); err != nil {
					return nil, err
				}
				cache[m.AssetID] = fs
			}
			m.Findings = fs
		}
		out[m.Kind+"\x00"+m.ItemID] = m
	}
	return out, nil
}

// FirmwareModelFindingsScoped returns the open findings of one component model (all its versions), worst first.
func (s *Store) FirmwareModelFindingsScoped(ctx context.Context, sc Scope, tenant, kind, vendor, model string, limit int) ([]AssetFinding, error) {
	return queryAll(ctx, s.q(), `SELECT f.asset_id, f.vuln_id, f.source, f.state, f.severity, f.kev, f.reason, f.first_seen, f.last_seen, f.feed_hash FROM asset_findings f
WHERE f.state IN ('affected','assess') AND f.asset_id IN (SELECT m.asset_id FROM firmware_matches m WHERE m.tenant_id=?1 AND m.kind=?2 AND m.mvendor=?3 COLLATE NOCASE AND m.mmodel=?4 COLLATE NOCASE AND m.asset_id<>'')
 AND `+assetScopeSQL("?1", "?5")+`
ORDER BY CASE f.severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 ELSE 3 END, f.vuln_id, f.source LIMIT ?6`,
		scanConfFinding, tenant, kind, vendor, model, sc.json(), limit)
}
