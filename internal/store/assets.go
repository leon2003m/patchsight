package store

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"time"

	"patchsight/internal/logonce"
)

// AssetRow is one external asset as the store keeps it (a mirror of the assets
// file). VersionSource is "config", "zabbix" or "none".
type AssetRow struct {
	ID, TenantID, Kind, Name string
	CPEVendor, CPEProduct    string
	Version, VersionSource   string
	VersionSeen, Owner       string
	ReviewDays               int
	// CPEPart is the CPE part (a, o or h). KEVVendor and KEVProduct override
	// the names matched in the KEV catalogue ("" = use the CPE names).
	CPEPart, KEVVendor, KEVProduct string
	// HWVendor and HWProduct name the hardware model of a firmware asset ("" = not named).
	HWVendor, HWProduct string
	// Zabbix version source (kind zabbix): VersionSeen is the last version
	// parsed from the item. VersionClock is the time Zabbix recorded that
	// value, VersionProblem why the last read gave no usable version,
	// VersionMaxAge how long a value counts as current, VersionChecked the
	// time of the last read attempt (all RFC3339 or empty).
	VersionClock, VersionProblem, VersionChecked string
	VersionMaxAge                                time.Duration
	// VersionNote is not stored: the matcher sets it to the reason a Zabbix
	// asset has no usable version, so findings and the page can show it.
	VersionNote string
	// CSAF are the names of the CSAF providers the asset uses; CSAFProducts
	// are CSAF product ids that mean the asset.
	CSAF, CSAFProducts []string
	// StoredListProblem is not stored: it says which stored list (csaf,
	// csaf_products) could not be read. The asset is still listed, with the lists
	// empty, but the pages and the status must show it as not checked.
	StoredListProblem string
}

func jsonList(l []string) string {
	if len(l) == 0 {
		return "[]"
	}
	b, _ := json.Marshal(l)
	return string(b)
}

// parseList reads a stored JSON string list. An empty value is an empty list; a
// value that is not valid JSON is an error, never a silently empty list.
func parseList(s string) ([]string, error) {
	if s == "" {
		return nil, nil
	}
	var l []string
	if err := json.Unmarshal([]byte(s), &l); err != nil {
		return nil, err
	}
	return l, nil
}

// assetListLog and assetListWarn: a corrupt stored list is logged once per asset
// while it lasts (the asset is also marked, see AssetRow.StoredListProblem).
var (
	assetListLog  = slog.Default
	assetListWarn logonce.Tracker
)

func (a AssetRow) part() string {
	if a.CPEPart == "" {
		return "a"
	}
	return a.CPEPart
}

// SyncAssets makes the assets table equal to rows: new ones are inserted,
// changed ones updated, and assets no longer in the file are deleted (their
// findings go with them; reviews and audit entries stay). One transaction.
func (s *Store) SyncAssets(ctx context.Context, rows []AssetRow) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	keep := make([]string, 0, len(rows))
	for _, a := range rows {
		keep = append(keep, a.ID)
		// version_seen is not touched: a later step fills it.
		if _, err := tx.ExecContext(ctx, `
INSERT INTO assets(id, tenant_id, kind, name, cpe_vendor, cpe_product, version, version_source, owner, review_days, cpe_part, kev_vendor, kev_product, version_max_age, csaf, csaf_products, hw_vendor, hw_product)
VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)
ON CONFLICT(id) DO UPDATE SET tenant_id=excluded.tenant_id, kind=excluded.kind, name=excluded.name,
  cpe_vendor=excluded.cpe_vendor, cpe_product=excluded.cpe_product, version=excluded.version,
  version_source=excluded.version_source, owner=excluded.owner, review_days=excluded.review_days,
  cpe_part=excluded.cpe_part, kev_vendor=excluded.kev_vendor, kev_product=excluded.kev_product,
  version_max_age=excluded.version_max_age, csaf=excluded.csaf, csaf_products=excluded.csaf_products, hw_vendor=excluded.hw_vendor, hw_product=excluded.hw_product`,
			a.ID, a.TenantID, a.Kind, a.Name, a.CPEVendor, a.CPEProduct, a.Version, a.VersionSource, a.Owner, a.ReviewDays, a.part(), a.KEVVendor, a.KEVProduct, int64(a.VersionMaxAge/time.Second), jsonList(a.CSAF), jsonList(a.CSAFProducts), a.HWVendor, a.HWProduct); err != nil {
			return err
		}
	}
	old, err := tx.QueryContext(ctx, `SELECT id FROM assets`)
	if err != nil {
		return err
	}
	defer old.Close() // every return path; the early Close frees the single pool connection
	var gone []string
	for old.Next() {
		var id string
		if err := old.Scan(&id); err != nil {
			_ = old.Close()
			return err
		}
		// A confirmation of unmanaged software, a firmware component and a software module mirror themselves as assets; the
		// assets file does not own it.
		if !slices.Contains(keep, id) && !IsUnmanagedAsset(id) && !IsFirmwareAsset(id) && !IsModuleAsset(id) {
			gone = append(gone, id)
		}
	}
	err = old.Err()
	_ = old.Close()
	if err != nil {
		return err
	}
	for _, id := range gone {
		if _, err := tx.ExecContext(ctx, `DELETE FROM assets WHERE id=?1`, id); err != nil {
			return err
		}
		// A removed asset is announced again if it comes back.
		if _, err := tx.ExecContext(ctx, `DELETE FROM asset_notified WHERE asset_id=?1`, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListAssetsScoped returns the assets of the tenants in sc, sorted by name then
// id. Every asset has a tenant, so a tenant scope never sees another tenant's
// asset; an empty scope sees none.
func (s *Store) ListAssetsScoped(ctx context.Context, sc Scope) ([]AssetRow, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT id, tenant_id, kind, name, cpe_vendor, cpe_product, version, version_source, version_seen, owner, review_days, cpe_part, kev_vendor, kev_product,
  version_clock, version_problem, version_checked, version_max_age, csaf, csaf_products, hw_vendor, hw_product
FROM assets
WHERE (?1='`+allJSON+`' OR tenant_id IN (SELECT value FROM json_each(?1)))
ORDER BY name, id`, sc.json())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AssetRow
	for rows.Next() {
		var a AssetRow
		var maxAge int64
		var csaf, csafProducts string
		if err := rows.Scan(&a.ID, &a.TenantID, &a.Kind, &a.Name, &a.CPEVendor, &a.CPEProduct, &a.Version, &a.VersionSource, &a.VersionSeen, &a.Owner, &a.ReviewDays, &a.CPEPart, &a.KEVVendor, &a.KEVProduct,
			&a.VersionClock, &a.VersionProblem, &a.VersionChecked, &maxAge, &csaf, &csafProducts, &a.HWVendor, &a.HWProduct); err != nil {
			return nil, err
		}
		a.VersionMaxAge = time.Duration(maxAge) * time.Second
		var e1, e2 error
		a.CSAF, e1 = parseList(csaf)
		a.CSAFProducts, e2 = parseList(csafProducts)
		if e1 != nil || e2 != nil {
			var bad []string
			if e1 != nil {
				bad = append(bad, "csaf")
			}
			if e2 != nil {
				bad = append(bad, "csaf_products")
			}
			a.StoredListProblem = "stored list unreadable: " + strings.Join(bad, ", ")
			assetListWarn.Warn(assetListLog(), "asset-list:"+a.ID, "asset has a corrupt stored list; it is shown as not checked",
				"asset", a.ID, "problem", a.StoredListProblem, "err", errors.Join(e1, e2))
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// SaveAssetVersion records the result of one read of a Zabbix item: version is
// what the regex found ("" if nothing), problem why there is no usable version
// ("" = fine), clock the time Zabbix recorded the value (zero = no value). The
// last good version_seen is kept while a read fails, but the matcher stops
// trusting it when the clock is older than the asset's max age.
func (s *Store) SaveAssetVersion(ctx context.Context, id, version, problem string, clock time.Time) error {
	c := ""
	if !clock.IsZero() {
		c = clock.UTC().Format(time.RFC3339Nano)
	}
	_, err := s.db.ExecContext(ctx, `
UPDATE assets SET version_seen=CASE WHEN ?2<>'' THEN ?2 ELSE version_seen END,
  version_problem=?3, version_clock=CASE WHEN ?4<>'' THEN ?4 ELSE version_clock END, version_checked=?5
WHERE id=?1 AND version_source='zabbix'`, id, version, problem, c, s.ts())
	return err
}

// PagePath is the page of the asset. The mirror asset of a module or of firmware has no page under /assets (a module id
// holds a slash), so it links to its own page.
func (a AssetRow) PagePath() string {
	switch {
	case IsModuleAsset(a.ID):
		return "/modules"
	case IsUnmanagedAsset(a.ID):
		return "/confirmations/" + strings.TrimPrefix(a.ID, unmanagedAssetPrefix)
	case IsFirmwareAsset(a.ID):
		return "/firmware/matching"
	}
	return "/assets/" + a.ID
}
