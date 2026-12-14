package store

import (
	"context"
	"database/sql"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

	"patchsight/internal/inventory"
)

// Main software: the software that a host is for (its application, not its libraries). Four kinds are
// detected from data that arrives through Zabbix, a fifth is added by hand. Only an entry that an admin
// confirmed is checked for new releases. Everything here is an update notice, never a finding.
const (
	MainGit    = "git"    // a git checkout: the installed version is the tag at HEAD
	MainDocker = "docker" // a container: the installed version is the image tag
	MainPkg    = "pkg"    // a vendor apt or rpm package: the latest version is the candidate of the package manager
	MainManual = "manual" // a binary or tarball: name, version and repository come from the admin

	// MaxMainSoftware bounds the confirmed entries (every repository is one GitHub request per interval).
	MaxMainSoftware = 200
	// MaxMainCandidates bounds the candidates shown per host and kind.
	MaxMainCandidates = 100
)

// MainKindLabel is the text of a kind for the UI.
func MainKindLabel(k string) string {
	switch k {
	case MainGit:
		return "git checkout"
	case MainDocker:
		return "container image"
	case MainPkg:
		return "vendor package"
	case MainManual:
		return "manual entry"
	}
	return k
}

// MainSoftware is one entry of the main software of a host: a candidate (not confirmed) or a confirmed one.
type MainSoftware struct {
	Host, Kind, Ref string
	Name            string // what the UI shows
	Detail          string // path, image reference or package source, for the admin to recognise it
	Confirmed       bool
	Repo            string // the confirmed repository, or the SUGGESTED one of a candidate ("" = none)
	RepoHint        string // where a suggestion comes from (fixed text)
	ConfirmedBy     string
	ConfirmedAt     string
	VersionAt       string // when the admin confirmed the version (manual entries) or the entry
	// Installed is the text of the installed version as the host reports it ("" = unknown). Compare is the version
	// that ClassifyUpdate reads (epoch and distribution revision removed); "" = cannot be compared.
	Installed, Compare string
	Ahead              bool // git: HEAD is commits after the tag
	// Candidate is the newest version the package manager offers (pkg), as the host reports it.
	Candidate string
	// Fixed lists the versions that fix an open finding of the package (pkg), as the host reports them.
	Fixed []string
	// Release is the latest release of Repo (nil = not checked yet, or no repository).
	Release *AppRelease
	// Present is false when the detected item is gone from the host (checkout, container or package).
	Present bool
}

// Latest is the version the update is measured against: the repository's latest release, else (pkg without a
// repository) the candidate of the package manager. ByVersion is true for the second case: no release notes
// exist, so the category comes from the version number only.
func (m MainSoftware) Latest() (latest string, byVersion bool) {
	if m.Release != nil && m.Release.Latest != "" {
		return m.Release.Latest, false
	}
	if m.Kind == MainPkg && m.Repo == "" && m.Candidate != "" {
		return inventory.PackageVersion(m.Candidate), true
	}
	return "", false
}

// RecordGitCheckouts replaces the checkouts of host with the list the agent reported.
func (s *Store) RecordGitCheckouts(ctx context.Context, host string, items []inventory.GitCheckout, at time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM git_checkouts WHERE host=?`, host); err != nil {
		return err
	}
	ts := at.UTC().Format(time.RFC3339Nano)
	for _, c := range items {
		// The remote is host input: strip credentials again, whatever the script did.
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO git_checkouts(host,path,remote,head,describe,seen_at) VALUES (?,?,?,?,?,?)`,
			host, c.Path, inventory.StripURLCredentials(c.Remote), c.Head, c.Describe, ts); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// PruneGitCheckouts deletes the checkouts of hosts that are no longer in the inventory.
func (s *Store) PruneGitCheckouts(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM git_checkouts WHERE host NOT IN (SELECT name FROM hosts)`)
	return err
}

// GitCheckouts returns the checkouts of host (for tests and the host page).
func (s *Store) GitCheckouts(ctx context.Context, host string) ([]inventory.GitCheckout, error) {
	return queryAllPtrs(ctx, s.db, `SELECT path,remote,head,describe FROM git_checkouts WHERE host=? ORDER BY path`,
		func(c *inventory.GitCheckout) []any { return []any{&c.Path, &c.Remote, &c.Head, &c.Describe} }, host)
}

type mainRow struct{ host, kind, ref, repo, manual, by, at, vat string }

func (s *Store) mainRows(ctx context.Context, where string, args ...any) ([]mainRow, error) {
	return queryAllPtrs(ctx, s.db, `SELECT host,kind,ref,repo,version_manual,confirmed_by,confirmed_at,version_at FROM main_software `+where+` ORDER BY host,kind,ref`,
		func(m *mainRow) []any {
			return []any{&m.host, &m.kind, &m.ref, &m.repo, &m.manual, &m.by, &m.at, &m.vat}
		}, args...)
}

// MainRepos returns the repositories of the confirmed main software (for the release check).
func (s *Store) MainRepos(ctx context.Context) ([]string, error) {
	return queryStrings(ctx, s.db, `SELECT DISTINCT repo FROM main_software WHERE repo<>'' ORDER BY repo`)
}

// resolveMain fills the installed version, the candidate and the release of a confirmed entry from the data of
// its host. A detected item that is gone from the host leaves Present false.
func (s *Store) resolveMain(ctx context.Context, rows []mainRow) ([]MainSoftware, error) {
	rels, err := s.Releases(ctx)
	if err != nil {
		return nil, err
	}
	hosts := map[string]bool{}
	for _, r := range rows {
		hosts[r.host] = true
	}
	out := make([]MainSoftware, 0, len(rows))
	cache := map[string]*hostMainData{}
	for _, r := range rows {
		d := cache[r.host]
		if d == nil {
			if d, err = s.loadHostMain(ctx, r.host); err != nil {
				return nil, err
			}
			cache[r.host] = d
		}
		m := MainSoftware{Host: r.host, Kind: r.kind, Ref: r.ref, Name: mainName(r.kind, r.ref), Confirmed: true, Repo: r.repo,
			ConfirmedBy: r.by, ConfirmedAt: r.at, VersionAt: r.vat}
		d.fill(&m, r.manual)
		if rel, ok := rels[r.repo]; ok && r.repo != "" {
			rc := rel
			m.Release = &rc
		}
		out = append(out, m)
	}
	return out, nil
}

func mainName(kind, ref string) string {
	if kind == MainGit {
		return path.Base(ref)
	}
	return ref
}

// hostMainData is what one host reports that main software is read from.
type hostMainData struct {
	checkouts  map[string]inventory.GitCheckout
	containers map[string][2]string // name -> image_ref, image_source
	pkgs       map[string]string    // name -> installed version
	outside    map[string]bool      // vendor packages (not from the distribution archive)
	cands      map[string]string    // name -> candidate
	candOK     bool
	fixed      map[string][]string // name -> fixed versions of open findings
}

func (s *Store) loadHostMain(ctx context.Context, host string) (*hostMainData, error) {
	d := &hostMainData{checkouts: map[string]inventory.GitCheckout{}, containers: map[string][2]string{}, pkgs: map[string]string{},
		outside: map[string]bool{}, fixed: map[string][]string{}}
	cs, err := s.GitCheckouts(ctx, host)
	if err != nil {
		return nil, err
	}
	for _, c := range cs {
		d.checkouts[c.Path] = c
	}
	cts, err := queryAll(ctx, s.db, `SELECT name,image_ref,image_source FROM containers WHERE host=? ORDER BY name`,
		func(r *sql.Rows, x *[3]string) error { return r.Scan(&x[0], &x[1], &x[2]) }, host)
	if err != nil {
		return nil, err
	}
	for _, c := range cts {
		d.containers[c[0]] = [2]string{c[1], c[2]}
	}
	pk, err := queryAll(ctx, s.db, `SELECT name,version FROM packages WHERE host=? ORDER BY name,version`,
		func(r *sql.Rows, x *[2]string) error { return r.Scan(&x[0], &x[1]) }, host)
	if err != nil {
		return nil, err
	}
	for _, p := range pk {
		d.pkgs[p[0]] = p[1]
	}
	od, err := queryAll(ctx, s.db, `SELECT o.name FROM out_of_distro o JOIN hosts h ON h.name=o.host WHERE o.host=? AND h.origin_state='ok'`,
		func(r *sql.Rows, n *string) error { return r.Scan(n) }, host)
	if err != nil {
		return nil, err
	}
	for _, n := range od {
		d.outside[n] = true
	}
	apt, err := s.HostApt(ctx, host)
	if err != nil {
		return nil, err
	}
	d.cands, d.candOK = apt.Candidates, apt.Usable
	fx, err := queryAll(ctx, s.q(), `SELECT pkg,fixed_version FROM findings WHERE host=?1 AND fixed_version<>'' AND ecosystem<>?2 AND NOT `+activeNotAffectedSQL("?3")+` ORDER BY pkg,fixed_version`,
		func(r *sql.Rows, x *[2]string) error { return r.Scan(&x[0], &x[1]) }, host, EcoGitHubRepo, s.nowStr())
	if err != nil {
		return nil, err
	}
	for _, f := range fx {
		d.fixed[f[0]] = append(d.fixed[f[0]], f[1])
	}
	return d, nil
}

// fill sets the version fields of m from the host data.
func (d *hostMainData) fill(m *MainSoftware, manual string) {
	switch m.Kind {
	case MainGit:
		c, ok := d.checkouts[m.Ref]
		m.Present = ok
		m.Detail = m.Ref
		if ok && c.Describe != "" {
			tag, ahead := inventory.GitTagVersion(c.Describe)
			m.Installed, m.Ahead = c.Describe, ahead
			m.Compare = tag // the web layer checks that it can be compared
		}
	case MainDocker:
		c, ok := d.containers[m.Ref]
		m.Present = ok
		m.Detail = c[0]
		if v, vok := inventory.ImageVersion(c[0]); ok && vok {
			m.Installed, m.Compare = v, v
		}
	case MainPkg:
		v, ok := d.pkgs[m.Ref]
		m.Present = ok
		m.Detail = "installed package"
		if ok {
			m.Installed = v
			m.Compare = inventory.PackageVersion(v)
			if d.candOK {
				m.Candidate = d.cands[m.Ref]
			}
			m.Fixed = d.fixed[m.Ref]
		}
	case MainManual:
		m.Present = true
		m.Detail = "added by hand"
		m.Installed = manual
		m.Compare = manual
	}
}

// MainSoftwareScoped returns the confirmed main software of the hosts in sc, with versions and releases.
func (s *Store) MainSoftwareScoped(ctx context.Context, sc Scope) ([]MainSoftware, error) {
	rows, err := s.mainRows(ctx, `WHERE `+hostScopeSQL("host", "?1"), sc.json())
	if err != nil {
		return nil, err
	}
	return s.resolveMain(ctx, rows)
}

// MainSoftwareAll returns the confirmed main software of every host (the release check and the notices).
func (s *Store) MainSoftwareAll(ctx context.Context) ([]MainSoftware, error) {
	rows, err := s.mainRows(ctx, `WHERE host IN (SELECT name FROM hosts)`)
	if err != nil {
		return nil, err
	}
	return s.resolveMain(ctx, rows)
}

// HostMainSoftware returns, for a host in sc, the confirmed entries and the detected candidates that are not
// confirmed yet. The candidates carry a repository SUGGESTION where the data gives one; it counts for nothing
// until an admin confirms it. ok is false when the host is not visible.
func (s *Store) HostMainSoftware(ctx context.Context, sc Scope, host string) (confirmed, candidates []MainSoftware, ok bool, err error) {
	if ok, err = s.hostInScope(ctx, sc, host); err != nil || !ok {
		return nil, nil, false, err
	}
	rows, err := s.mainRows(ctx, `WHERE host=?1`, host)
	if err != nil {
		return nil, nil, false, err
	}
	if confirmed, err = s.resolveMain(ctx, rows); err != nil {
		return nil, nil, false, err
	}
	done := map[string]bool{}
	for _, c := range confirmed {
		done[c.Kind+"\x00"+c.Ref] = true
	}
	d, err := s.loadHostMain(ctx, host)
	if err != nil {
		return nil, nil, false, err
	}
	add := func(m MainSoftware) {
		if !done[m.Kind+"\x00"+m.Ref] {
			m.Host, m.Present = host, true
			candidates = append(candidates, m)
		}
	}
	// git checkouts
	paths := make([]string, 0, len(d.checkouts))
	for p := range d.checkouts {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		c := d.checkouts[p]
		m := MainSoftware{Kind: MainGit, Ref: p, Name: mainName(MainGit, p), Detail: p}
		d.fill(&m, "")
		if r := inventory.GitHubRepoFromURL(c.Remote); r != "" {
			m.Repo, m.RepoHint = r, "the git remote of the checkout"
		}
		add(m)
	}
	// containers with a version tag
	names := make([]string, 0, len(d.containers))
	for n := range d.containers {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		c := d.containers[n]
		if _, vok := inventory.ImageVersion(c[0]); !vok {
			continue
		}
		m := MainSoftware{Kind: MainDocker, Ref: n, Name: n, Detail: c[0]}
		d.fill(&m, "")
		if r := inventory.GitHubRepoFromURL(c[1]); r != "" {
			m.Repo, m.RepoHint = r, "the image label org.opencontainers.image.source"
		} else if r := inventory.ImageRepoGuess(c[0]); r != "" {
			m.Repo, m.RepoHint = r, "the image name (a guess)"
		}
		add(m)
	}
	// vendor packages
	pn := make([]string, 0, len(d.outside))
	for n := range d.outside {
		if _, has := d.pkgs[n]; has {
			pn = append(pn, n)
		}
	}
	sort.Strings(pn)
	for _, n := range pn {
		m := MainSoftware{Kind: MainPkg, Ref: n, Name: n}
		d.fill(&m, "")
		add(m)
	}
	if len(candidates) > 3*MaxMainCandidates {
		candidates = candidates[:3*MaxMainCandidates]
	}
	return confirmed, candidates, true, nil
}

func (s *Store) hostInScope(ctx context.Context, sc Scope, host string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosts WHERE name=?1 AND `+hostScopeSQL("name", "?2"), host, sc.json()).Scan(&n)
	return n > 0, err
}

// ConfirmMainSoftware records "this is the main software of host" for the item (kind, ref) and its repository.
// The caller decides who may call this (a global admin, as for the application mappings). A detected item
// (git, docker, pkg) must exist on the host; a manual entry needs a valid name, a version that can be
// compared, and a repository. repo may be empty only for kind pkg (classified by version number only). An
// existing entry is replaced (a new repository or version); the version date is then set again.
func (s *Store) ConfirmMainSoftware(ctx context.Context, sc Scope, actor, host, kind, ref, repo, version string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosts WHERE name=?1 AND `+hostScopeSQL("name", "?2"), host, sc.json()).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return ErrHostNotVisible
	}
	if repo != "" && !inventory.ValidRepo(repo) {
		return fmt.Errorf("%w: invalid repository", ErrInvalid)
	}
	var q string
	switch kind {
	case MainGit:
		q = `SELECT COUNT(*) FROM git_checkouts WHERE host=?1 AND path=?2`
	case MainDocker:
		q = `SELECT COUNT(*) FROM containers WHERE host=?1 AND name=?2`
	case MainPkg:
		q = `SELECT COUNT(*) FROM packages WHERE host=?1 AND name=?2`
	case MainManual:
		if !inventory.ValidMainName(ref) || repo == "" {
			return fmt.Errorf("%w: a manual entry needs a name and a repository", ErrInvalid)
		}
		if version == "" {
			return fmt.Errorf("%w: a manual entry needs a version", ErrInvalid)
		}
	default:
		return fmt.Errorf("%w: unknown kind", ErrInvalid)
	}
	if kind != MainPkg && repo == "" {
		return fmt.Errorf("%w: a repository is needed", ErrInvalid)
	}
	if kind != MainManual {
		if err := tx.QueryRowContext(ctx, q, host, ref).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return ErrNoSuggestion
		}
		version = ""
	}
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM main_software WHERE NOT (host=?1 AND kind=?2 AND ref=?3)`, host, kind, ref).Scan(&n); err != nil {
		return err
	}
	if n >= MaxMainSoftware {
		return fmt.Errorf("%w: too many main software entries", ErrInvalid)
	}
	now := s.ts()
	if _, err := tx.ExecContext(ctx, `INSERT INTO main_software(host,kind,ref,repo,version_manual,confirmed_by,confirmed_at,version_at) VALUES (?,?,?,?,?,?,?,?)
ON CONFLICT(host,kind,ref) DO UPDATE SET repo=excluded.repo, version_manual=excluded.version_manual, confirmed_by=excluded.confirmed_by, confirmed_at=excluded.confirmed_at, version_at=excluded.version_at`,
		host, kind, ref, repo, version, actor, now, now); err != nil {
		return err
	}
	if err := s.appendAuditTx(ctx, tx, actor, "main_software_confirm", host, "kind="+kind+" ref="+ref+" repo="+repo+" version="+version); err != nil {
		return err
	}
	return tx.Commit()
}

// UnconfirmMainSoftware removes a confirmed entry (it is no longer checked or announced).
func (s *Store) UnconfirmMainSoftware(ctx context.Context, sc Scope, actor, host, kind, ref string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosts WHERE name=?1 AND `+hostScopeSQL("name", "?2"), host, sc.json()).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return ErrHostNotVisible
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM main_software WHERE host=? AND kind=? AND ref=?`, host, kind, ref)
	if err != nil {
		return err
	}
	if c, _ := res.RowsAffected(); c == 0 {
		return ErrNoSuggestion
	}
	if err := s.appendAuditTx(ctx, tx, actor, "main_software_remove", host, "kind="+kind+" ref="+strings.TrimSpace(ref)); err != nil {
		return err
	}
	return tx.Commit()
}
