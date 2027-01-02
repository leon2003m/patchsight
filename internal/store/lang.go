package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"patchsight/internal/inventory"
)

// MaxLangAge bounds the age of the host-generated language list, independently of its Zabbix item clock.
const MaxLangAge = 72 * time.Hour

// Ecosystems of findings. EcoOS is every operating-system package, whatever the package format of the
// host (dpkg, rpm, apk, pacman): the format follows from the OS of the host (HostPackageFormatsScoped),
// so it is not stored per row. Only EcoOS findings can become fix proposals.
const (
	EcoOS       = "os"
	EcoPyPI     = inventory.EcoPyPI
	EcoNPM      = inventory.EcoNPM
	EcoComposer = inventory.EcoComposer
	EcoCargo    = inventory.EcoCargo
	EcoGem      = inventory.EcoGem
	EcoGolang   = inventory.EcoGolang
	EcoMaven    = inventory.EcoMaven
)

// appRow is a SQL condition on a row of lang_packages: a detected PHP
// application (composer root package), see inventory.LangPackage.IsApp. Every
// application counts as not covered, whatever Trivy finds for it.
const appRow = `(ecosystem='composer' AND path LIKE '%/vendor/composer/installed.php')`

// unparsedRow is a SQL condition on a row of lang_packages: the "not scanned"
// marker of a lockfile ecosystem (inventory.LangPackage.IsUnparsed). It counts
// as not covered like an application, but has no advisory source or repository.
const unparsedRow = `(ecosystem IN ('cargo','golang','maven') AND name='unparsed-lockfile' AND version='unknown')`

// notCoveredRow is an application, a "not scanned" marker or a Go program without a CVE source (software_modules.go).
const notCoveredRow = `(` + appRow + ` OR ` + unparsedRow + ` OR ` + goModuleNotCovered + ` OR ` + gemNotCovered + `)`

// notCoveredCount is the SQL count of the not covered items of the host h (a row of hosts): the rows of notCoveredRow, and one for
// the Perl distributions together (cpanNotCovered): their number says nothing about the risk, the missing source is one gap.
const notCoveredCount = `((SELECT COUNT(*) FROM lang_packages WHERE host=h.name AND ` + notCoveredRow + `) + (SELECT COUNT(*)>0 FROM lang_packages WHERE host=h.name AND ` + cpanNotCovered + `))`

// LangInfo is the state of the Python/npm/composer inventory of a host. Packages and
// Findings are only meaningful for State == StateOK (Findings may be the last
// known ones otherwise).
type LangInfo struct {
	State     string // unknown | ok
	At        string // when the host generated the list, RFC3339; "" = unknown
	Truncated bool   // the host cut the list at its cap
	Packages  []inventory.LangPackage
	Findings  []Finding // non-OS findings other than github-repo (application advisory) findings
}

// saveLangTx records the lang state and packages of a host snapshot. nil Lang
// leaves the defaults (unknown, no rows).
func saveLangTx(ctx context.Context, tx *sql.Tx, h HostSnapshot) error {
	if h.Lang == nil {
		return nil
	}
	at := ""
	if !h.Lang.GeneratedAt.IsZero() {
		at = h.Lang.GeneratedAt.UTC().Format(time.RFC3339)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE hosts SET lang_state=?, lang_at=?, lang_truncated=? WHERE name=?`,
		StateOK, at, h.Lang.Truncated, h.Name); err != nil {
		return err
	}
	for _, p := range h.Lang.Packages {
		cpeVendor, cpeProduct := moduleCPE(p)
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO lang_packages(host,ecosystem,name,version,path,count,role,cpe_vendor,cpe_product) VALUES (?,?,?,?,?,?,?,?,?)`,
			h.Name, p.Ecosystem, p.Name, p.Version, p.Path, p.Count, langRole(p), cpeVendor, cpeProduct); err != nil {
			return err
		}
	}
	for _, p := range h.Lang.Plugins {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO app_plugins(host,app,kind,slug,version,path,count) VALUES (?,?,?,?,?,?,?)`,
			h.Name, p.App, p.Kind, p.Slug, p.Version, p.Path, p.Count); err != nil {
			return err
		}
	}
	return nil
}

// PluginView is one plugin, theme or module of a web application with its coverage.
type PluginView struct {
	inventory.AppPlugin
	// Covered is true only when an advisory source checked the plugin. No source exists for
	// plugins yet (a plugin is not a composer package and has no mapped repository), so it is
	// always false: such a plugin is "Not scanned", never clean.
	Covered bool
	Reason  string
}

// pluginView evaluates the coverage of a plugin. Every plugin is not covered; the reason says why.
func pluginView(p inventory.AppPlugin) PluginView {
	v := PluginView{AppPlugin: p, Reason: "no advisory source for plugins"}
	if !p.Matchable() {
		v.Reason = "version unknown, and " + v.Reason
	}
	return v
}

// HostPluginsScoped returns the plugins of the web applications of host, with their coverage. The
// list is empty when the lang state of the host is not ok (unknown is not "no plugins").
func (s *Store) HostPluginsScoped(ctx context.Context, sc Scope, host string) ([]PluginView, error) {
	if ok, err := s.hostVisible(ctx, sc, host); err != nil || !ok {
		if err == nil {
			err = ErrHostNotVisible
		}
		return nil, err
	}
	ps, err := queryAll(ctx, s.q(),
		`SELECT app,kind,slug,version,path,count FROM app_plugins WHERE host=?1 AND EXISTS(SELECT 1 FROM hosts WHERE name=?1 AND lang_state='ok') ORDER BY app,kind,slug,version`,
		func(r *sql.Rows, p *inventory.AppPlugin) error {
			return r.Scan(&p.App, &p.Kind, &p.Slug, &p.Version, &p.Path, &p.Count)
		}, host)
	if err != nil {
		return nil, err
	}
	out := make([]PluginView, len(ps))
	for i, p := range ps {
		out[i] = pluginView(p)
	}
	return out, nil
}

// HostLangPackages returns the Python/npm packages of a host and whether the
// list is known (ok=false: state unknown, the slice is empty and must not be
// read as "none installed").
func (s *Store) HostLangPackages(ctx context.Context, host string) (pkgs []inventory.LangPackage, ok bool, err error) {
	var state string
	if err = s.db.QueryRowContext(ctx, `SELECT lang_state FROM hosts WHERE name=?`, host).Scan(&state); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if state != StateOK {
		return nil, false, nil
	}
	pkgs, err = queryAll(ctx, s.db,
		`SELECT ecosystem,name,version,path,count,role FROM lang_packages WHERE host=? ORDER BY ecosystem,name,version`,
		func(r *sql.Rows, p *inventory.LangPackage) error {
			var role string
			if err := r.Scan(&p.Ecosystem, &p.Name, &p.Version, &p.Path, &p.Count, &role); err != nil {
				return err
			}
			// as ParseLang: Main marks the program of a Go, gem or probe module, not a composer application (IsApp)
			p.Main = role == "app" && p.Ecosystem != inventory.EcoComposer
			return nil
		}, host)
	return pkgs, err == nil, err
}

// HostLang returns the lang inventory state and the language-package findings
// of a host for display.
func (s *Store) HostLang(ctx context.Context, host string) (LangInfo, error) {
	li := LangInfo{State: StateUnknown}
	var trunc int
	if err := s.db.QueryRowContext(ctx, `SELECT lang_state, lang_at, lang_truncated FROM hosts WHERE name=?`, host).
		Scan(&li.State, &li.At, &trunc); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return li, err
	}
	li.Truncated = trunc == 1
	var err error
	if li.State == StateOK {
		if li.Packages, _, err = s.HostLangPackages(ctx, host); err != nil {
			return li, err
		}
	}
	li.Findings, err = queryAll(ctx, s.db, `SELECT `+findingCols+` FROM findings WHERE host=?1 AND ecosystem NOT IN ('os',?2,?4) AND NOT `+activeNotAffectedSQL("?3")+findingOrder,
		scanFinding, host, EcoGitHubRepo, s.nowStr(), EcoNVDCPE)
	return li, err
}
