package store

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/knownmod"
)

// Software modules (docs/SOFTWARE-MODULES.md). A software module is a program that the host scanner found outside the
// package manager and that has an identity and a version of its own: the main module of a Go binary, or a PHP application
// (the composer root package). It is a row of lang_packages with role 'app'. The Go binary's dependencies stay plain rows.
//
// Coverage is decided from shipped data only. A Go module is covered when its module path is in the list of known modules
// (internal/knownmod), its version is a release and the NVD data of its CPE was fetched. Everything else is "detected, not
// covered": the absence of a finding is no proof. A PHP application keeps the coverage of its advisory mapping.

// Sources of a software module.
const (
	ModSourceGoMain   = "golang-main"
	ModSourceComposer = "composer-root"
	ModSourceGem      = "gem-wrapper"
	ModSourceProbe    = "version-file"
)

// Coverage states of a software module.
const (
	ModCovered    = "covered"
	ModNotCovered = "not-covered"
)

// ModuleAssetKind is the kind of the asset rows that mirror software modules for the NVD match.
const ModuleAssetKind = "swmodule"

const moduleAssetPrefix = "swmod:"

// IsModuleAsset reports whether an asset id belongs to a software module mirror asset.
func IsModuleAsset(id string) bool { return strings.HasPrefix(id, moduleAssetPrefix) }

// moduleAssetVersion is the version that NVD is asked about: a Go version without its leading "v".
func moduleAssetVersion(v string) string { return strings.TrimPrefix(v, "v") }

// ModuleAssetID is the id of the mirror asset of a tenant, CPE and program version.
func ModuleAssetID(tenant, vendor, product, version string) string {
	return moduleAssetPrefix + tenant + "/a:" + vendor + ":" + product + "@" + moduleAssetVersion(version)
}

// moduleAssetSQL is ModuleAssetID for a row l of lang_packages joined with its host h.
const moduleAssetSQL = `'` + moduleAssetPrefix + `'||COALESCE(h.tenant_id,'')||'/a:'||l.cpe_vendor||':'||l.cpe_product||'@'||CASE WHEN l.version GLOB 'v*' THEN substr(l.version,2) ELSE l.version END`

// nvdModuleRow is a SQL condition on a row of lang_packages: a software module whose findings come from the NVD match of its
// CPE: the main module of a Go program, or a program found by a version file (probe).
const nvdModuleRow = `(role='app' AND ecosystem IN ('golang','probe'))`

// NVDStaleAfter: an NVD feed whose last success is older than this covers nothing (assetfeed.StaleAfter is the same limit).
const NVDStaleAfter = 48 * time.Hour

// nvdFresh is the SQL condition "the feed_state row fs had a success within NVDStaleAfter".
const nvdFresh = `fs.last_ok<>'' AND julianday(fs.last_ok)>julianday('now','-48 hours')`

// goModuleNotCovered is a SQL condition on a row of lang_packages: a module of nvdModuleRow without a CVE source (no CPE known,
// or its NVD data was never fetched or is stale). cpe_vendor is only set for a release version (see saveLangTx).
const goModuleNotCovered = `(` + nvdModuleRow + ` AND NOT (cpe_vendor<>'' AND EXISTS (SELECT 1 FROM feed_state fs WHERE fs.name='` + FeedPrefixNVD + `a:'||cpe_vendor||':'||cpe_product AND ` + nvdFresh + `)))`

// gemNotCovered is a SQL condition on a row of lang_packages: a gem program whose version could not be read. A gem with a
// version is covered by the Ruby advisories of the vulnerability scan.
const gemNotCovered = `(role='app' AND ecosystem='gem' AND version='unknown')`

// cpanNotCovered is a SQL condition on a row of lang_packages: a Perl distribution. No vulnerability source reads CPAN
// metadata, so each one is inventory only.
const cpanNotCovered = `ecosystem='cpan'`

// moduleCPE returns the CPE of a lang row that is a software module ("" when none is known). Only a Go program or a
// version-file probe that is in the shipped lists, with a release version, has one.
func moduleCPE(p inventory.LangPackage) (vendor, product string) {
	if !p.Main || !p.ReleaseVersion() {
		return "", ""
	}
	switch p.Ecosystem {
	case inventory.EcoGolang:
		if m, ok := knownmod.Lookup(p.Name); ok {
			return m.Vendor, m.Product
		}
	case inventory.EcoProbe:
		if m, ok := knownmod.LookupProbe(p.Name); ok {
			return m.Vendor, m.Product
		}
	}
	return "", ""
}

// langRole is the role column of a lang row.
func langRole(p inventory.LangPackage) string {
	if p.IsModule() {
		return "app"
	}
	return ""
}

// SoftwareModule is one program detected on a host.
type SoftwareModule struct {
	Host     string
	Source   string // ModSourceGoMain | ModSourceComposer
	Identity string // Go module path or composer package name
	Version  string
	Path     string // the binary, or the composer metadata file
	PURL     string // "" when the version is no release
	// CPEVendor and CPEProduct name the NVD product ("" = none known).
	CPEVendor, CPEProduct string
	Evidence              string // what was read, from where
	Coverage              string // ModCovered | ModNotCovered
	Reason                string // why it is not covered, or what covers it
	Open                  int    // findings in an open state: from the vulnerability scan and from the NVD match
	// AssetID is the mirror asset that carries the NVD findings ("" when there is no CPE match).
	AssetID string
	// exactTag: a git checkout that sits exactly on a tag, the only one the advisory matcher reads.
	exactTag bool
}

// Product is the name shown for the module: the product name of the known list, else the identity.
func (m SoftwareModule) Product() string {
	switch m.Source {
	case ModSourceGoMain:
		if k, ok := knownmod.Lookup(m.Identity); ok {
			return k.Name
		}
	case ModSourceProbe:
		if k, ok := knownmod.LookupProbe(m.Identity); ok {
			return k.Name
		}
		return strings.TrimPrefix(m.Identity, "file-")
	}
	return m.Identity
}

// SourceLabel is the text shown for the source.
func (m SoftwareModule) SourceLabel() string {
	switch m.Source {
	case ModSourceGoMain:
		return "Go program"
	case ModSourceGem:
		return "Ruby gem program"
	case ModSourceProbe:
		return "program with a version file"
	case ModSourceGit:
		return "Git checkout"
	case ModSourceRepo:
		return "private repository"
	}
	return "PHP application"
}

type moduleRow struct {
	SoftwareModule
	eco     string
	fetched bool
	matched bool   // the NVD data was matched against this version
	lastOK  string // last success of the NVD feed, "" = never
	scanned bool   // the host had a successful vulnerability scan in the last 24 hours
}

// matchPendingReason: the NVD data is there, but no match pass has finished for this version.
const matchPendingReason = "waiting for matching against the NVD data"

// goModuleView fills purl, evidence, coverage and reason of a Go program module.
func goModuleView(r moduleRow) SoftwareModule {
	m := r.SoftwareModule
	p := inventory.LangPackage{Ecosystem: inventory.EcoGolang, Name: m.Identity, Version: m.Version, Path: m.Path, Main: true}
	m.PURL = p.PURL()
	m.Evidence = fmt.Sprintf("Go build information of the program at %s: main module %s, version %s", m.Path, m.Identity, m.Version)
	m.Coverage = ModNotCovered
	switch {
	case !p.Matchable():
		m.Reason = "no version could be read from the build information"
	case !p.ReleaseVersion():
		m.Reason = "the version is a build revision, not a release: no vulnerability feed can match it"
	case m.CPEVendor == "":
		m.Reason = "no vulnerability feed is known for this module (it is not in the shipped list of modules with an NVD product)"
	case !r.fetched:
		m.Reason = nvdMissingReason(r)
	case !r.matched:
		m.Reason = matchPendingReason
	default:
		m.Coverage = ModCovered
		m.Reason = "matched to NVD product " + m.CPEVendor + ":" + m.CPEProduct + "; findings come from the binary at " + m.Path
	}
	return m
}

// probeView fills evidence, coverage and reason of a program found by a version file.
func probeView(r moduleRow) SoftwareModule {
	m := r.SoftwareModule
	p := inventory.LangPackage{Ecosystem: inventory.EcoProbe, Name: m.Identity, Version: m.Version, Path: m.Path, Main: true}
	known, listed := knownmod.LookupProbe(m.Identity)
	what := "a version file next to the executable"
	if listed {
		what = known.Evidence
	}
	m.Evidence = fmt.Sprintf("%s in %s: version %s", what, m.Path, m.Version)
	m.Coverage = ModNotCovered
	switch {
	case !p.Matchable():
		m.Reason = "no version could be read from the file"
	case m.CPEVendor == "" && listed:
		m.Reason = "the NVD CPE dictionary has no product for this program: no vulnerability feed can match it"
	case m.CPEVendor == "":
		m.Reason = "no vulnerability feed is known for this program (it has no entry with an NVD product in the shipped list)"
	case !r.fetched:
		m.Reason = nvdMissingReason(r)
	case !r.matched:
		m.Reason = matchPendingReason
	default:
		m.Coverage = ModCovered
		m.Reason = "matched to NVD product " + m.CPEVendor + ":" + m.CPEProduct
	}
	return m
}

// nvdMissingReason says why the NVD data of the product of r covers nothing.
func nvdMissingReason(r moduleRow) string {
	what := "the NVD data of " + r.CPEVendor + ":" + r.CPEProduct
	if r.lastOK == "" {
		return what + " is not fetched yet"
	}
	return what + " is stale, last success " + r.lastOK
}

// gemView fills purl, evidence, coverage and reason of a gem program (a RubyGems wrapper script).
func gemView(r moduleRow) SoftwareModule {
	m := r.SoftwareModule
	p := inventory.LangPackage{Ecosystem: inventory.EcoGem, Name: m.Identity, Version: m.Version, Path: m.Path, Main: true}
	m.PURL = p.PURL()
	m.Evidence = fmt.Sprintf("RubyGems wrapper script %s: gem %s, version %s (from the gemspec of the installed gem)", m.Path, m.Identity, m.Version)
	switch {
	case !p.Matchable():
		m.Coverage, m.Reason = ModNotCovered, "the wrapper names the gem, but no installed gemspec gives its version"
	case !r.scanned:
		m.Coverage, m.Reason = ModNotCovered, "the host has no successful vulnerability scan of the last 24 hours"
	default:
		m.Coverage, m.Reason = ModCovered, "matched to the Ruby advisories of the vulnerability scan (pkg:gem purl)"
	}
	return m
}

// SoftwareModulesScoped lists the software modules of the hosts in sc (one host when host is not ""), sorted by host,
// product and path. A host whose lang list is not known (state unknown) has no modules in the list: unknown is not "none".
func (s *Store) SoftwareModulesScoped(ctx context.Context, sc Scope, host string) ([]SoftwareModule, error) {
	if host != "" {
		if ok, err := s.hostVisible(ctx, sc, host); err != nil || !ok {
			if err == nil {
				err = ErrHostNotVisible
			}
			return nil, err
		}
	}
	silencedScope := sc
	if host != "" {
		silencedScope = sc.only(host)
	}
	var rows []moduleRow
	err := s.readSnapshot(ctx, func(st *Store) error {
		silenced, err := st.silencedPairs(ctx, silencedScope)
		if err != nil {
			return err
		}
		rows, err = queryAllPtrs(ctx, st.q(), `
SELECT l.host, l.ecosystem, l.name, l.version, l.path, l.cpe_vendor, l.cpe_product,
  l.cpe_vendor<>'' AND EXISTS (SELECT 1 FROM feed_state fs WHERE fs.name='`+FeedPrefixNVD+`a:'||l.cpe_vendor||':'||l.cpe_product AND `+nvdFresh+`),
  COALESCE((SELECT fs.last_ok FROM feed_state fs WHERE l.cpe_vendor<>'' AND fs.name='`+FeedPrefixNVD+`a:'||l.cpe_vendor||':'||l.cpe_product),''),
  CASE WHEN l.cpe_vendor<>'' THEN `+moduleAssetSQL+` ELSE '' END,
  EXISTS (SELECT 1 FROM assets a WHERE a.id=`+moduleAssetSQL+` AND a.nvd_matched=1),
  (SELECT COUNT(*) FROM (SELECT f.vuln_id FROM asset_findings f WHERE l.cpe_vendor<>'' AND f.asset_id=`+moduleAssetSQL+` AND f.state IN ('affected','assess')
    AND `+silencedKeySQL+` NOT IN (SELECT value FROM json_each(?4))
    AND NOT EXISTS (SELECT 1 FROM findings WHERE findings.host=l.host AND findings.ecosystem=l.ecosystem AND findings.pkg=l.name AND findings.installed=l.version AND findings.vuln_id=f.vuln_id AND `+activeNotAffectedSQL("?3")+`)
    UNION SELECT vuln_id FROM findings WHERE findings.host=l.host AND findings.ecosystem=l.ecosystem AND findings.pkg=l.name AND findings.installed=l.version AND NOT `+activeNotAffectedSQL("?3")+`)),
  EXISTS (SELECT 1 FROM scan_state sc WHERE sc.host=l.host AND sc.ok=1 AND julianday(sc.last_ok_at) BETWEEN julianday(?3,'-24 hours') AND julianday(?3,'+1 hour'))
FROM lang_packages l JOIN hosts h ON h.name=l.host AND h.lang_state='ok'
WHERE l.role='app' AND (?2='' OR l.host=?2) AND `+hostScopeSQL("l.host", "?1")+`
ORDER BY l.host, l.name, l.path`,
			func(m *moduleRow) []any {
				return []any{&m.Host, &m.eco, &m.Identity, &m.Version, &m.Path, &m.CPEVendor, &m.CPEProduct, &m.fetched, &m.lastOK, &m.AssetID, &m.matched, &m.Open, &m.scanned}
			}, sc.json(), host, s.nowStr(), silenced)
		return err
	})
	if err != nil {
		return nil, err
	}
	var views map[[2]string]AppView
	for _, r := range rows {
		if r.eco == inventory.EcoComposer {
			if views, err = s.composerViews(ctx, host); err != nil {
				return nil, err
			}
			break
		}
	}
	out := make([]SoftwareModule, 0, len(rows))
	for _, r := range rows {
		switch r.eco {
		case inventory.EcoGolang:
			r.Source = ModSourceGoMain
			out = append(out, goModuleView(r))
			continue
		case inventory.EcoProbe:
			r.Source = ModSourceProbe
			out = append(out, probeView(r))
			continue
		case inventory.EcoGem:
			r.Source = ModSourceGem
			r.CPEVendor, r.CPEProduct, r.AssetID = "", "", ""
			out = append(out, gemView(r))
			continue
		}
		m := r.SoftwareModule
		m.Source, m.AssetID, m.CPEVendor, m.CPEProduct = ModSourceComposer, "", "", ""
		p := inventory.LangPackage{Ecosystem: inventory.EcoComposer, Name: m.Identity, Version: m.Version, Path: m.Path}
		m.PURL = p.PURL()
		m.Evidence = fmt.Sprintf("Composer metadata file %s: root package %s, version %s", m.Path, m.Identity, m.Version)
		m.Coverage, m.Reason = ModNotCovered, "no advisory source is confirmed for this application"
		if v, ok := views[[2]string{m.Host, m.Path}]; ok {
			if v.Covered {
				m.Coverage, m.Reason = ModCovered, "matched to the advisories of "+v.Repo
			} else if len(v.Reasons) > 0 {
				m.Reason = strings.Join(v.Reasons, "; ")
			}
		}
		out = append(out, m)
	}
	// Only the modules above come from the language list; Git checkouts and repositories have their own age rule.
	if err := s.expireModuleCoverage(ctx, out); err != nil {
		return nil, err
	}
	gits, err := s.gitModules(ctx, sc, host)
	if err != nil {
		return nil, err
	}
	projects, err := s.projectModules(ctx, sc, host, true)
	if err != nil {
		return nil, err
	}
	gits = append(gits, projects...)
	if len(gits) > 0 {
		out = append(out, gits...)
		sort.SliceStable(out, func(i, j int) bool {
			a, b := out[i], out[j]
			if a.Host != b.Host {
				return a.Host < b.Host
			}
			if a.Identity != b.Identity {
				return a.Identity < b.Identity
			}
			return a.Path < b.Path
		})
	}
	return out, nil
}

// expireModuleCoverage takes "covered" from the language-list modules of hosts whose language list is older than a day.
func (s *Store) expireModuleCoverage(ctx context.Context, ms []SoftwareModule) error {
	hs, err := queryAll(ctx, s.q(), `SELECT name, lang_at FROM hosts WHERE lang_state='ok'`,
		func(r *sql.Rows, v *[2]string) error { return r.Scan(&v[0], &v[1]) })
	if err != nil {
		return err
	}
	old := map[string]bool{}
	for _, h := range hs {
		old[h[0]] = langOutdated(StateOK, h[1], s.now())
	}
	for i := range ms {
		if old[ms[i].Host] && ms[i].Coverage == ModCovered {
			ms[i].Coverage, ms[i].Reason = ModNotCovered, "the language inventory is older than 24 hours"
		}
	}
	return nil
}

// composerViews returns the coverage of the PHP applications of host ("" = every host) by host and metadata path.
func (s *Store) composerViews(ctx context.Context, host string) (map[[2]string]AppView, error) {
	vs, err := s.appViews(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make(map[[2]string]AppView, len(vs))
	for _, v := range vs {
		out[[2]string{v.Host, v.Path}] = v
	}
	return out, nil
}

// ModuleDetail is one software module with its findings.
type ModuleDetail struct {
	SoftwareModule
	// Findings are the results of the vulnerability scan for the module's package (they carry the path of the binary).
	Findings []Finding
	// NVD are the findings of the NVD match of the module's CPE.
	NVD []AssetFinding
}

// SoftwareModuleScoped returns one module of a host in scope by its path (ok=false: no host named, none, or the host is not visible).
// Two modules can share a path (a version file and a git checkout): source chooses one ("" = the first).
func (s *Store) SoftwareModuleScoped(ctx context.Context, sc Scope, host, path, source string) (ModuleDetail, bool, error) {
	if host == "" { // "" lists every host in SoftwareModulesScoped: a path alone does not name a module
		return ModuleDetail{}, false, nil
	}
	ms, err := s.SoftwareModulesScoped(ctx, sc, host)
	if err != nil {
		if err == ErrHostNotVisible {
			return ModuleDetail{}, false, nil
		}
		return ModuleDetail{}, false, err
	}
	for _, m := range ms {
		if m.Path != path || (source != "" && m.Source != source) {
			continue
		}
		d := ModuleDetail{SoftwareModule: m}
		if m.Source == ModSourceRepo {
			deps, err := s.projectDepsJSON(ctx, m.Host, m.Identity, m.Path)
			if err == nil {
				var all []Finding
				if all, err = s.projectHostFindings(ctx, m.Host); err == nil {
					d.Findings, err = matchProjectFindings(all, deps)
				}
			}
			if err != nil {
				return ModuleDetail{}, false, err
			}
			return d, true, nil
		}
		eco := inventory.EcoGolang
		switch m.Source {
		case ModSourceComposer:
			eco = inventory.EcoComposer
		case ModSourceGem:
			eco = inventory.EcoGem
		case ModSourceProbe:
			eco = inventory.EcoProbe
		case ModSourceGit:
			eco = EcoGitHubRepo
		}
		if d.Findings, err = queryAll(ctx, s.q(), `SELECT `+findingCols+` FROM findings WHERE host=?1 AND ecosystem=?2 AND pkg=?3 AND installed=?4 AND NOT `+activeNotAffectedSQL("?5")+findingOrder,
			scanFinding, m.Host, eco, m.Identity, m.Version, s.nowStr()); err != nil {
			return ModuleDetail{}, false, err
		}
		if m.AssetID != "" {
			if d.NVD, err = s.FindingsOfAssetScoped(ctx, sc, m.AssetID); err != nil {
				return ModuleDetail{}, false, err
			}
		}
		return d, true, nil
	}
	return ModuleDetail{}, false, nil
}

// SyncModuleAssets makes the mirror assets of software modules equal to the Go programs and version-file probes that the hosts report: one asset
// for each tenant, CPE and version, so the NVD matcher of external assets, confirmed software and firmware does the match.
// An asset whose program is gone is removed with its findings. A program is not gone while the lang list of a host that
// had it is unknown: the asset stays, so an outage does not drop its findings. Only changed rows are written.
func (s *Store) SyncModuleAssets(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	type want struct{ tenant, vendor, product, version string }
	rows, err := queryAllTx(ctx, tx, `SELECT DISTINCT COALESCE(h.tenant_id,''), l.cpe_vendor, l.cpe_product, l.version
FROM lang_packages l JOIN hosts h ON h.name=l.host AND h.lang_state='ok' WHERE `+nvdModuleRow+` AND l.cpe_vendor<>''`,
		func(r *sql.Rows, w *want) error { return r.Scan(&w.tenant, &w.vendor, &w.product, &w.version) })
	if err != nil {
		return err
	}
	desired := make(map[string]want, len(rows))
	for _, w := range rows {
		desired[ModuleAssetID(w.tenant, w.vendor, w.product, w.version)] = w
	}
	held, err := heldModuleAssetsTx(ctx, tx)
	if err != nil {
		return err
	}
	have, err := queryAllTx(ctx, tx, `SELECT id FROM assets WHERE kind=?1`, func(r *sql.Rows, v *string) error { return r.Scan(v) }, ModuleAssetKind)
	if err != nil {
		return err
	}
	haveSet := make(map[string]bool, len(have))
	for _, id := range have {
		haveSet[id] = true
		if _, ok := desired[id]; !ok && !held[id] {
			for _, q := range []string{`DELETE FROM assets WHERE id=?1`, `DELETE FROM asset_notified WHERE asset_id=?1`} {
				if _, err := tx.ExecContext(ctx, q, id); err != nil {
					return err
				}
			}
		}
	}
	ids := make([]string, 0, len(desired))
	for id := range desired {
		if !haveSet[id] {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	for _, id := range ids {
		w := desired[id]
		if _, err := tx.ExecContext(ctx, `INSERT INTO assets(id, tenant_id, kind, name, cpe_vendor, cpe_product, version, version_source, owner, review_days, cpe_part)
VALUES(?1,?2,?3,?4,?5,?6,?7,'config','swmodule',0,'a')`,
			id, w.tenant, ModuleAssetKind, w.vendor+":"+w.product+" program", w.vendor, w.product, moduleAssetVersion(w.version)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// heldModuleAssetsTx records which mirror assets the programs of each host want (module_asset_hosts) and returns the ids
// that a host with an unknown lang list had when its list was last current. The lang rows of such a host are gone with the
// snapshot that reported it, so this record is the only trace. A current list replaces the rows of its host, and a host
// that left the inventory loses them.
func heldModuleAssetsTx(ctx context.Context, tx *sql.Tx) (map[string]bool, error) {
	const currentFrom = ` FROM lang_packages l JOIN hosts h ON h.name=l.host AND h.lang_state='ok' WHERE ` + nvdModuleRow + ` AND l.cpe_vendor<>''`
	const current = `SELECT l.host, ` + moduleAssetSQL + currentFrom
	for _, q := range []string{
		`DELETE FROM module_asset_hosts WHERE host NOT IN (SELECT name FROM hosts)`,
		`DELETE FROM module_asset_hosts WHERE host IN (SELECT name FROM hosts WHERE lang_state='ok') AND (host, asset_id) NOT IN (` + current + `)`,
		// Only the links that are new or changed are written. Several packages can name one asset (module paths that differ
		// in case): the smallest one stands for the link (SQLite takes the bare columns from the row of MIN), so that two
		// of them do not replace each other at every sync.
		`INSERT OR REPLACE INTO module_asset_hosts(host, asset_id, ecosystem, pkg, installed) SELECT c.host, c.aid, c.eco, c.pkg, c.ver FROM (
  SELECT l.host AS host, ` + moduleAssetSQL + ` AS aid, l.ecosystem AS eco, l.name AS pkg, l.version AS ver, MIN(l.ecosystem||char(31)||l.name||char(31)||l.version)` + currentFrom + `
  GROUP BY l.host, aid) c
 WHERE NOT EXISTS (SELECT 1 FROM module_asset_hosts m WHERE m.host=c.host AND m.asset_id=c.aid AND m.ecosystem=c.eco AND m.pkg=c.pkg AND m.installed=c.ver)`,
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return nil, err
		}
	}
	ids, err := queryAllTx(ctx, tx, `SELECT DISTINCT m.asset_id FROM module_asset_hosts m JOIN hosts h ON h.name=m.host WHERE h.lang_state<>'ok'`,
		func(r *sql.Rows, v *string) error { return r.Scan(v) })
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(ids))
	for _, id := range ids {
		out[id] = true
	}
	return out, nil
}

// moduleExplainsSQL is the SQL condition "unmanaged row u is explained by a software module": the entry IS the program or
// the install folder of a module of the same host: the program or wrapper script of the module, the install folder of a
// version-file probe, the root folder of a PHP application or of a git checkout. A module that is only somewhere below the
// entry explains nothing: the folder can hold other software, and a false alarm is better than a missed program. The host
// must have a current lang list. An expired git checkout list (ExpireGitCheckouts) explains nothing.
const moduleExplainsSQL = `(EXISTS (SELECT 1 FROM lang_packages m JOIN hosts mh ON mh.name=m.host AND mh.lang_state='ok'
   WHERE m.host=u.host AND m.role='app' AND (m.path=u.path OR (m.ecosystem='composer' AND m.path=u.path||'/vendor/composer/installed.php')))
   OR EXISTS (SELECT 1 FROM git_checkouts g JOIN hosts gh ON gh.name=g.host AND gh.lang_state='ok'
   WHERE g.host=u.host AND g.module_repo<>'' AND g.seen_at<>'' AND g.path=u.path))`

// LangUnknownHostsScoped counts the hosts in sc whose language inventory is not current (state unknown) and all hosts in sc.
// The modules of such a host are unknown, not "none".
func (s *Store) LangUnknownHostsScoped(ctx context.Context, sc Scope) (unknown, total int, err error) {
	err = s.q().QueryRowContext(ctx, `SELECT COUNT(*) FILTER (WHERE lang_state<>'ok'), COUNT(*) FROM hosts WHERE `+hostScopeSQL("name", "?1"), sc.json()).Scan(&unknown, &total)
	return unknown, total, err
}
