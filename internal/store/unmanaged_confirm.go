package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Confirmations of software outside the package manager (docs/REFERENCE.md,
// "Confirm unmanaged software"). A confirmation says: this path on this host
// (or on every host of the tenant) is product X version Y. The product is
// matched against NVD by CPE through an external asset 'unmanaged:<id>' that
// the store keeps in step with the confirmation, so there is one matcher.

// Kinds of an unmanaged entry, as in the unmanaged table.
const (
	UnmanagedFile    = "file"
	UnmanagedProcess = "process"
	// UnmanagedKmod is an out-of-tree kernel module (docs/KMOD.md); its path is the module name.
	UnmanagedKmod = "kmod"
)

// UnmanagedAssetKind is the kind of the asset rows that mirror confirmations.
const UnmanagedAssetKind = "unmanaged"

// unmanagedAssetPrefix starts the asset id of a confirmation. A colon cannot
// occur in an id of the assets file, so the two never collide.
const unmanagedAssetPrefix = "unmanaged:"

// ErrNoConfirmation is returned when a removal names a confirmation that does
// not exist or is not visible to the caller.
var ErrNoConfirmation = errors.New("no such confirmation")

// Limits of the free text fields.
const (
	maxConfPath    = 1024
	maxConfProduct = 120
	maxConfVersion = 64
	maxConfCPE     = 64
)

var cpeNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.~+%-]*$`)

// UnmanagedAssetID is the id of the asset that mirrors confirmation id.
func UnmanagedAssetID(id int64) string { return unmanagedAssetPrefix + strconv.FormatInt(id, 10) }

// IsUnmanagedAsset reports whether an asset id belongs to a confirmation.
func IsUnmanagedAsset(id string) bool { return strings.HasPrefix(id, unmanagedAssetPrefix) }

// UnmanagedConfirmation is one confirmation.
type UnmanagedConfirmation struct {
	ID                       int64
	TenantID, Host           string // Host "" = every host of the tenant
	Kind, Path               string
	Product                  string
	CPEPart, CPEVendor       string
	CPEProduct, Version      string
	ConfirmedBy, ConfirmedAt string
	CreatedBy, CreatedAt     string
	// Present: the path is in the inventory of a host the confirmation covers.
	// Stale: it is gone while the host delivered a current list (the
	// confirmation stays; its findings are closed). Neither: the host did not
	// deliver the list, so nothing is known.
	Present, Stale bool
	// Open counts the findings in state affected or assess; Findings all.
	Open, Findings int
	// Checked: the NVD data of the product was fetched at least once.
	Checked bool
}

// AssetID is the id of the mirrored asset.
func (c UnmanagedConfirmation) AssetID() string { return UnmanagedAssetID(c.ID) }

// UnmanagedConfirmationInput is what an admin submits. Host names a host the
// admin sees; its tenant becomes the confirmation's tenant. AllHosts makes the
// confirmation apply to every host of that tenant.
type UnmanagedConfirmationInput struct {
	Host, Kind, Path string
	AllHosts         bool
	Product          string
	CPEVendor        string
	CPEProduct       string
	Version          string
}

// ValidCPEName reports whether s is a usable CPE vendor or product name:
// lower case, no colon, no space, not * or -.
func ValidCPEName(s string) bool { return len(s) <= maxConfCPE && cpeNameRe.MatchString(s) }

func (in *UnmanagedConfirmationInput) clean() error {
	in.Product, in.Version = strings.TrimSpace(in.Product), strings.TrimSpace(in.Version)
	in.CPEVendor, in.CPEProduct = strings.ToLower(strings.TrimSpace(in.CPEVendor)), strings.ToLower(strings.TrimSpace(in.CPEProduct))
	switch {
	case in.Kind != UnmanagedFile && in.Kind != UnmanagedProcess && in.Kind != UnmanagedKmod:
		return invalid("unknown kind")
	case in.Path == "" || len(in.Path) > maxConfPath || !utf8.ValidString(in.Path) || strings.ContainsAny(in.Path, "\x00\n\r"):
		return invalid("invalid path")
	case in.Product == "" || utf8.RuneCountInString(in.Product) > maxConfProduct || strings.ContainsAny(in.Product, "\x00\n\r"):
		return invalid("the product name is required (at most 120 characters, one line)")
	case !ValidCPEName(in.CPEVendor) || !ValidCPEName(in.CPEProduct):
		return invalid("the CPE vendor and product must be lower case letters, digits, . _ ~ + % or -, without colon or space (vendor:product as in NVD, for example openbsd:openssh)")
	case in.Version == "" || utf8.RuneCountInString(in.Version) > maxConfVersion || strings.ContainsAny(in.Version, "\x00\n\r\t :*"):
		return invalid("the version is required (at most 64 characters, no space, colon or *)")
	}
	return nil
}

// tenantOfHostTx returns the tenant of a host in the scope; ErrHostNotVisible if it is not there.
func tenantOfHostTx(ctx context.Context, tx *sql.Tx, sc Scope, host string) (string, error) {
	var t sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT tenant_id FROM hosts WHERE name=?1 AND `+hostScopeSQL("name", "?2"), host, sc.json()).Scan(&t)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrHostNotVisible
	}
	return t.String, err
}

// upsertConfAssetTx makes the asset row of confirmation c equal to it.
func upsertConfAssetTx(ctx context.Context, tx *sql.Tx, c UnmanagedConfirmation) error {
	// The findings of the old product or version say nothing about the new one.
	const changed = ` WHERE asset_id=?1 AND EXISTS (SELECT 1 FROM assets WHERE id=?1 AND (cpe_vendor<>?2 OR cpe_product<>?3 OR version<>?4))`
	for _, q := range []string{`DELETE FROM asset_findings` + changed, `DELETE FROM asset_notified` + changed} {
		if _, err := tx.ExecContext(ctx, q, c.AssetID(), c.CPEVendor, c.CPEProduct, c.Version); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, `
INSERT INTO assets(id, tenant_id, kind, name, cpe_vendor, cpe_product, version, version_source, owner, review_days, cpe_part)
VALUES(?1,?2,?3,?4,?5,?6,?7,'config',?8,0,'a')
ON CONFLICT(id) DO UPDATE SET tenant_id=excluded.tenant_id, name=excluded.name, cpe_vendor=excluded.cpe_vendor,
  cpe_product=excluded.cpe_product, version=excluded.version, owner=excluded.owner, nvd_matched=0`,
		c.AssetID(), c.TenantID, UnmanagedAssetKind, c.Product, c.CPEVendor, c.CPEProduct, c.Version, c.ConfirmedBy)
	return err
}

// ConfirmUnmanagedScoped creates a confirmation, or updates the one for the
// same place (tenant, host or all hosts, kind, path): that is the edit. The
// host must be in sc (an admin scope). The write is audited.
func (s *Store) ConfirmUnmanagedScoped(ctx context.Context, sc Scope, actor string, in UnmanagedConfirmationInput) (UnmanagedConfirmation, error) {
	if err := in.clean(); err != nil {
		return UnmanagedConfirmation{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return UnmanagedConfirmation{}, err
	}
	defer func() { _ = tx.Rollback() }()
	tenant, err := tenantOfHostTx(ctx, tx, sc, in.Host)
	if err != nil {
		return UnmanagedConfirmation{}, err
	}
	host := in.Host
	if in.AllHosts {
		host = ""
	}
	now := s.ts()
	c := UnmanagedConfirmation{TenantID: tenant, Host: host, Kind: in.Kind, Path: in.Path, Product: in.Product,
		CPEPart: "a", CPEVendor: in.CPEVendor, CPEProduct: in.CPEProduct, Version: in.Version,
		ConfirmedBy: actor, ConfirmedAt: now, CreatedBy: actor, CreatedAt: now}
	err = tx.QueryRowContext(ctx, `SELECT id, created_by, created_at FROM unmanaged_confirmations WHERE tenant_id=?1 AND host=?2 AND kind=?3 AND path=?4`,
		tenant, host, in.Kind, in.Path).Scan(&c.ID, &c.CreatedBy, &c.CreatedAt)
	action := "unmanaged_confirm"
	switch {
	case errors.Is(err, sql.ErrNoRows):
		var res sql.Result
		zid := "" // a confirmation for all hosts of the tenant has no host binding
		if host != "" {
			if zid, err = hostZabbixIDTx(ctx, tx, host); err != nil { // host binding (hostbind.go)
				return UnmanagedConfirmation{}, err
			}
		}
		res, err = tx.ExecContext(ctx, `INSERT INTO unmanaged_confirmations(tenant_id,host,kind,path,product,cpe_part,cpe_vendor,cpe_product,version,confirmed_by,confirmed_at,created_by,created_at,zabbix_id)
VALUES(?1,?2,?3,?4,?5,'a',?6,?7,?8,?9,?10,?9,?10,?11)`, tenant, host, in.Kind, in.Path, in.Product, in.CPEVendor, in.CPEProduct, in.Version, actor, now, zid)
		if err == nil {
			c.ID, err = res.LastInsertId()
		}
	case err == nil:
		action = "unmanaged_confirm_edit"
		_, err = tx.ExecContext(ctx, `UPDATE unmanaged_confirmations SET product=?2,cpe_vendor=?3,cpe_product=?4,version=?5,confirmed_by=?6,confirmed_at=?7 WHERE id=?1`,
			c.ID, in.Product, in.CPEVendor, in.CPEProduct, in.Version, actor, now)
	}
	if err != nil {
		return UnmanagedConfirmation{}, err
	}
	if err := upsertConfAssetTx(ctx, tx, c); err != nil {
		return UnmanagedConfirmation{}, err
	}
	if err := s.refreshConfRollupsTx(ctx, tx, c.TenantID, c.Host, c.Kind, c.Path); err != nil {
		return UnmanagedConfirmation{}, err
	}
	if err := s.appendAuditTx(ctx, tx, actor, action, "unmanaged:"+strconv.FormatInt(c.ID, 10), confAuditParams(c)); err != nil {
		return UnmanagedConfirmation{}, err
	}
	return c, tx.Commit()
}

func confAuditParams(c UnmanagedConfirmation) string {
	where := "host=" + c.Host
	if c.Host == "" {
		where = "host=*"
	}
	return fmt.Sprintf("%s kind=%s path=%q cpe=%s:%s version=%q tenant=%s", where, c.Kind, c.Path, c.CPEVendor, c.CPEProduct, c.Version, c.TenantID)
}

// EditUnmanagedConfirmationScoped changes product, CPE and version of a
// confirmation (place and path stay). The confirmation must belong to a tenant
// in sc; the write is audited.
func (s *Store) EditUnmanagedConfirmationScoped(ctx context.Context, sc Scope, actor string, id int64, in UnmanagedConfirmationInput) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	c, err := getConfTx(ctx, tx, sc, id)
	if err != nil {
		return err
	}
	in.Kind, in.Path = c.Kind, c.Path
	if err := in.clean(); err != nil {
		return err
	}
	c.Product, c.CPEVendor, c.CPEProduct, c.Version = in.Product, in.CPEVendor, in.CPEProduct, in.Version
	c.ConfirmedBy, c.ConfirmedAt = actor, s.ts()
	if _, err := tx.ExecContext(ctx, `UPDATE unmanaged_confirmations SET product=?2,cpe_vendor=?3,cpe_product=?4,version=?5,confirmed_by=?6,confirmed_at=?7 WHERE id=?1`,
		id, c.Product, c.CPEVendor, c.CPEProduct, c.Version, actor, c.ConfirmedAt); err != nil {
		return err
	}
	if err := upsertConfAssetTx(ctx, tx, c); err != nil {
		return err
	}
	if err := s.refreshConfRollupsTx(ctx, tx, c.TenantID, c.Host, c.Kind, c.Path); err != nil {
		return err
	}
	if err := s.appendAuditTx(ctx, tx, actor, "unmanaged_confirm_edit", "unmanaged:"+strconv.FormatInt(id, 10), confAuditParams(c)); err != nil {
		return err
	}
	return tx.Commit()
}

// RemoveUnmanagedConfirmationScoped deletes a confirmation and its asset (the
// findings go with the asset). The confirmation must belong to a tenant in sc.
func (s *Store) RemoveUnmanagedConfirmationScoped(ctx context.Context, sc Scope, actor string, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	c, err := getConfTx(ctx, tx, sc, id)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM unmanaged_confirmations WHERE id=?1`, id); err != nil {
		return err
	}
	for _, q := range []string{`DELETE FROM assets WHERE id=?1`, `DELETE FROM asset_notified WHERE asset_id=?1`} {
		if _, err := tx.ExecContext(ctx, q, c.AssetID()); err != nil {
			return err
		}
	}
	if err := s.refreshConfRollupsTx(ctx, tx, c.TenantID, c.Host, c.Kind, c.Path); err != nil {
		return err
	}
	if err := s.appendAuditTx(ctx, tx, actor, "unmanaged_confirm_remove", "unmanaged:"+strconv.FormatInt(id, 10), confAuditParams(c)); err != nil {
		return err
	}
	return tx.Commit()
}

const confCols = `c.id, c.tenant_id, c.host, c.kind, c.path, c.product, c.cpe_part, c.cpe_vendor, c.cpe_product, c.version, c.confirmed_by, c.confirmed_at, c.created_by, c.created_at`

func getConfTx(ctx context.Context, tx *sql.Tx, sc Scope, id int64) (UnmanagedConfirmation, error) {
	cs, err := queryAllTx(ctx, tx, `SELECT `+confCols+` FROM unmanaged_confirmations c WHERE c.id=?1 AND `+assetScopeSQL("c.tenant_id", "?2"),
		func(r *sql.Rows, c *UnmanagedConfirmation) error { return r.Scan(c.baseDest()...) }, id, sc.json())
	if err != nil {
		return UnmanagedConfirmation{}, err
	}
	if len(cs) == 0 {
		return UnmanagedConfirmation{}, ErrNoConfirmation
	}
	return cs[0], nil
}

// confPickSQL is the SELECT that picks the confirmation of unmanaged row u (a
// host's own before one for all hosts of its tenant). The software tab and the
// counts share it.
const confPickSQL = `SELECT c.id FROM unmanaged_confirmations c WHERE c.kind=u.kind AND c.path=u.path
   AND (c.host=u.host AND c.tenant_id=(SELECT COALESCE(tenant_id,'') FROM hosts WHERE name=u.host)
     OR (c.host='' AND c.tenant_id=(SELECT tenant_id FROM hosts WHERE name=u.host))) ORDER BY c.host='' LIMIT 1`

// nvdRefreshedSQL: the feed_state row fs had a real success. Migration 0206 set the success time of older data to the
// epoch: that data covers nothing until a full fetch.
const nvdRefreshedSQL = `fs.last_ok>'1970-01-02'`

// confCheckedSQL: the confirmation c was matched against NVD data of a real fetch, and no recompute is pending.
const confCheckedSQL = `EXISTS (SELECT 1 FROM assets a JOIN feed_state fs ON fs.name='` + FeedPrefixNVD + `'||c.cpe_part||':'||c.cpe_vendor||':'||c.cpe_product
    WHERE a.id='` + unmanagedAssetPrefix + `'||c.id AND a.nvd_matched=1 AND ` + nvdRefreshedSQL + `)`

// confMatchedSQL is the condition "unmanaged row u is confirmed and matched": its confirmation exists and was
// checked (confCheckedSQL). Only such rows count as covered; anything else stays not covered.
const confMatchedSQL = `EXISTS (SELECT 1 FROM unmanaged_confirmations c WHERE c.id=(` + confPickSQL + `) AND ` + confCheckedSQL + `)`

// refreshConfRollupsTx recomputes the inventory counts of the hosts that
// unmanaged rows of the given kind and path sit on (only host when it is not
// ""; only tenant when it is not ""), so the numbers follow a confirmation.
func (s *Store) refreshConfRollupsTx(ctx context.Context, tx *sql.Tx, tenant, host, kind, path string) error {
	hs, err := queryAllTx(ctx, tx, `SELECT DISTINCT u.host FROM unmanaged_all u JOIN hosts h ON h.name=u.host
WHERE u.kind=?1 AND u.path=?2 AND (?3='' OR u.host=?3) AND (?4='' OR h.tenant_id=?4)`,
		func(r *sql.Rows, h *string) error { return r.Scan(h) }, kind, path, host, tenant)
	if err != nil || len(hs) == 0 {
		return err
	}
	return s.refreshRollups(ctx, tx, hs, partInv)
}

// refreshConfFeedRollupsTx recomputes the inventory counts of the hosts whose
// confirmations use the NVD feed cpeKey ("part:vendor:product"): fetching its
// data makes them matched.
func (s *Store) refreshConfFeedRollupsTx(ctx context.Context, tx *sql.Tx, cpeKey string) error {
	hs, err := queryAllTx(ctx, tx, `SELECT DISTINCT u.host FROM unmanaged_confirmations c JOIN unmanaged_all u ON `+confCovers+`
WHERE c.cpe_part||':'||c.cpe_vendor||':'||c.cpe_product=?1`,
		func(r *sql.Rows, h *string) error { return r.Scan(h) }, cpeKey)
	if err != nil || len(hs) == 0 {
		return err
	}
	return s.refreshRollups(ctx, tx, hs, partInv)
}

// confCovers is the SQL condition "unmanaged row u is covered by confirmation c".
const confCovers = `u.kind=c.kind AND u.path=c.path AND (u.host=c.host AND u.host IN (SELECT name FROM hosts WHERE COALESCE(tenant_id,'')=c.tenant_id) OR (c.host='' AND u.host IN (SELECT name FROM hosts WHERE tenant_id=c.tenant_id)))`

// confItemSQL is the Zabbix item that lists the paths of confirmation c (files and processes).
const confItemSQL = `CASE c.kind WHEN 'file' THEN 'patchsight.unmanaged.files' ELSE 'patchsight.unmanaged.procs' END`

// confHiddenSQL is the condition "the list of covered host h could miss the path of confirmation c": there is no
// current list, the list is incomplete for another reason than single unreadable paths, the path is at or below an
// unreadable path, or a listed folder above it stands for it (the agent merges a list over its cap into folders).
// Such a host never proves that the software is gone. A host without any agent item has no list at all and
// does not count. Kernel modules have their own state (kmod_hosts).
const confHiddenSQL = `c.kind<>'kmod' AND (
    (CASE c.kind WHEN 'file' THEN h.files_state ELSE h.procs_state END<>'ok' AND h.no_agent_items=0)
    OR EXISTS (SELECT 1 FROM item_cut_reasons r WHERE r.host=h.name AND r.item=` + confItemSQL + ` AND r.code<>'` + CutUnreadable + `')
    OR EXISTS (SELECT 1 FROM unreadable_paths p WHERE p.host=h.name AND p.source=` + confItemSQL + ` AND (c.path=p.path OR substr(c.path,1,length(p.path)+1)=p.path||'/'))
    OR EXISTS (SELECT 1 FROM unmanaged_all a WHERE a.host=h.name AND a.kind=c.kind AND substr(c.path,1,length(a.path)+1)=a.path||'/'))`

// confState is the SQL that fills Present, Stale, Open, Findings and Checked
// of a confirmation row c. A host list counts only when its state is ok, and the path is gone (stale) only
// when no covered host could miss it (confHiddenSQL).
const confState = `
 EXISTS (SELECT 1 FROM unmanaged_all u WHERE ` + confCovers + `),
 CASE WHEN EXISTS (SELECT 1 FROM unmanaged_all u WHERE ` + confCovers + `) THEN 0
  WHEN EXISTS (SELECT 1 FROM hosts h WHERE (h.name=c.host AND COALESCE(h.tenant_id,'')=c.tenant_id OR (c.host='' AND h.tenant_id=c.tenant_id)) AND ` + confHiddenSQL + `) THEN 0
  WHEN EXISTS (SELECT 1 FROM hosts h WHERE (h.name=c.host AND COALESCE(h.tenant_id,'')=c.tenant_id OR (c.host='' AND h.tenant_id=c.tenant_id)) AND CASE c.kind WHEN 'file' THEN h.files_state WHEN 'kmod' THEN CASE WHEN EXISTS (SELECT 1 FROM kmod_hosts k WHERE k.host=h.name AND k.reason='') THEN 'ok' ELSE '' END ELSE h.procs_state END='ok') THEN 1 ELSE 0 END,
 (SELECT COUNT(*) FROM asset_findings f WHERE f.asset_id='` + unmanagedAssetPrefix + `'||c.id AND f.state IN ('affected','assess')),
 (SELECT COUNT(*) FROM asset_findings f WHERE f.asset_id='` + unmanagedAssetPrefix + `'||c.id),
 ` + confCheckedSQL

// baseDest are the scan targets of the columns in confCols.
func (c *UnmanagedConfirmation) baseDest() []any {
	return []any{&c.ID, &c.TenantID, &c.Host, &c.Kind, &c.Path, &c.Product, &c.CPEPart, &c.CPEVendor, &c.CPEProduct, &c.Version, &c.ConfirmedBy, &c.ConfirmedAt, &c.CreatedBy, &c.CreatedAt}
}

func scanConfState(r *sql.Rows, c *UnmanagedConfirmation) error {
	return r.Scan(append(c.baseDest(), &c.Present, &c.Stale, &c.Open, &c.Findings, &c.Checked)...)
}

func scanConfFinding(r *sql.Rows, f *AssetFinding) error {
	dst := []any{&f.AssetID, &f.VulnID, &f.Source, &f.State, &f.Severity, &f.KEV, &f.Reason, &f.FirstSeen, &f.LastSeen, &f.FeedHash}
	return r.Scan(dst...)
}

// ListUnmanagedConfirmationsScoped returns the confirmations of the tenants in
// sc with their state, oldest id first (the page sorts).
func (s *Store) ListUnmanagedConfirmationsScoped(ctx context.Context, sc Scope) ([]UnmanagedConfirmation, error) {
	return queryAll(ctx, s.db, `SELECT `+confCols+`,`+confState+` FROM unmanaged_confirmations c WHERE `+assetScopeSQL("c.tenant_id", "?1")+` ORDER BY c.id`,
		scanConfState, sc.json())
}

// GetUnmanagedConfirmationScoped returns one confirmation in scope (ok=false: none or not visible).
func (s *Store) GetUnmanagedConfirmationScoped(ctx context.Context, sc Scope, id int64) (UnmanagedConfirmation, bool, error) {
	cs, err := queryAll(ctx, s.db, `SELECT `+confCols+`,`+confState+` FROM unmanaged_confirmations c WHERE c.id=?1 AND `+assetScopeSQL("c.tenant_id", "?2"),
		scanConfState, id, sc.json())
	if err != nil || len(cs) == 0 {
		return UnmanagedConfirmation{}, false, err
	}
	return cs[0], true, nil
}

// HostUnmanagedConfirmationsScoped returns the confirmations that apply to a
// host (its own and the ones for all hosts of its tenant), with their state.
// A host outside the scope gives ErrHostNotVisible.
func (s *Store) HostUnmanagedConfirmationsScoped(ctx context.Context, sc Scope, host string) ([]UnmanagedConfirmation, error) {
	tenant, ok, err := s.HostTenantScoped(ctx, sc, host)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrHostNotVisible
	}
	return queryAll(ctx, s.db, `SELECT `+confCols+`,`+confState+` FROM unmanaged_confirmations c WHERE c.tenant_id=?1 AND (c.host=?2 OR c.host='') ORDER BY c.path, c.host DESC`,
		scanConfState, tenant, host)
}

// StaleUnmanagedAssets returns the ids of the confirmation assets whose path is
// gone from every host they cover (the hosts delivered a current list). The
// feed runner closes the findings of these.
func (s *Store) StaleUnmanagedAssets(ctx context.Context) (map[string]bool, error) {
	cs, err := s.ListUnmanagedConfirmationsScoped(ctx, AllScope)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, c := range cs {
		if c.Stale {
			out[c.AssetID()] = true
		}
	}
	return out, nil
}

// FindingsOfAssetScoped returns the findings of one asset whose tenant is in
// sc, worst state first.
func (s *Store) FindingsOfAssetScoped(ctx context.Context, sc Scope, assetID string) ([]AssetFinding, error) {
	return queryAll(ctx, s.db, `SELECT f.asset_id, f.vuln_id, f.source, f.state, f.severity, f.kev, f.reason, f.first_seen, f.last_seen, f.feed_hash
FROM asset_findings f JOIN assets a ON a.id=f.asset_id WHERE f.asset_id=?1 AND `+assetScopeSQL("a.tenant_id", "?2")+`
ORDER BY CASE f.state WHEN 'affected' THEN 0 WHEN 'assess' THEN 1 ELSE 2 END, f.vuln_id, f.source`,
		scanConfFinding, assetID, sc.json())
}
