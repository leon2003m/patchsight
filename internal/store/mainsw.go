package store

import (
	"context"
	"database/sql"
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"
	"time"

	"patchsight/internal/inventory"
)

// Main software: the software that a host is for (its application, not its libraries). Four kinds are
// detected from data that arrives through Zabbix, a fifth is added by hand. An entry is checked for new releases
// when an admin confirmed it, or when it was detected with a repository from a reliable source (the public
// GitHub origin of a git checkout, the OCI source label of an image) and no admin rejected it (Auto). Only a
// confirmed entry is announced. Everything here is an update notice, never a finding.
const (
	MainGit    = "git"    // a git checkout: the installed version is the tag at HEAD
	MainDocker = "docker" // a container: the installed version is the image tag, else the admin's entry, else the image version label
	MainPkg    = "pkg"    // a vendor apt or rpm package: the latest version is the candidate of the package manager
	MainManual = "manual" // a binary or tarball: name, version and repository come from the admin

	// MaxMainSoftware bounds the confirmed entries (every repository is one GitHub request per interval).
	MaxMainSoftware = 200
	// MaxMainCandidates bounds the candidates shown per host and kind.
	MaxMainCandidates = 100
)

// The sources of the version of a container (MainSoftware.VersionFrom).
const (
	VersionFromTag   = "image tag"
	VersionFromLabel = "image label org.opencontainers.image.version"
	VersionFromAdmin = "entry of an admin"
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
	Auto            bool   // counted without an admin: detected with a repository from a reliable source
	Rejected        bool   // an admin rejected or removed it: never counted automatically again
	Repo            string // the counted repository, or the SUGGESTED one of a candidate ("" = none)
	RepoHint        string // where the repository of a detected item comes from (fixed text)
	ConfirmedBy     string
	ConfirmedAt     string
	VersionAt       string // when the admin confirmed the version (manual entries) or the entry
	// Installed is the text of the installed version as the host reports it ("" = unknown). Compare is the version
	// that ClassifyUpdate reads (epoch and distribution revision removed); "" = cannot be compared.
	Installed, Compare string
	// VersionFrom says where the version of a container comes from: VersionFromTag, VersionFromAdmin or VersionFromLabel ("" for
	// the other kinds and for a container without a version).
	VersionFrom string
	Ahead       bool // git: HEAD is commits after the tag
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
	return s.recordGitCheckouts(ctx, host, items, at, false)
}

// RecordCutGitCheckouts stores a list that the agent cut ("@truncated"): a checkout that is not in it may still be
// there, so its row stays, with its old report time (ExpireGitCheckouts ages it out).
func (s *Store) RecordCutGitCheckouts(ctx context.Context, host string, items []inventory.GitCheckout, at time.Time) error {
	return s.recordGitCheckouts(ctx, host, items, at, true)
}

func (s *Store) recordGitCheckouts(ctx context.Context, host string, items []inventory.GitCheckout, at time.Time, cut bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	before, err := gitExplainTx(ctx, tx, host)
	if err != nil {
		return err
	}
	if !cut {
		if _, err := tx.ExecContext(ctx, `DELETE FROM git_checkouts WHERE host=?`, host); err != nil {
			return err
		}
	}
	ts := at.UTC().Format(time.RFC3339Nano)
	for _, c := range items {
		// The remote is host input: strip credentials again, whatever the script did.
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO git_checkouts(host,path,remote,head,describe,seen_at,commit_date,module_repo,public_remote) VALUES (?,?,?,?,?,?,?,?,?)`,
			host, c.Path, inventory.StripURLCredentials(c.Remote), c.Head, c.Describe, ts, c.CommitDate, gitModuleRepo(c), c.PublicGitHub()); err != nil {
			return err
		}
	}
	after, err := gitExplainTx(ctx, tx, host)
	if err != nil {
		return err
	}
	if !slices.Equal(before, after) { // the paths that the checkouts explain changed: count the unknown software again
		if err := s.refreshRollups(ctx, tx, []string{host}, partInv); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// gitExplainTx lists the paths of host that a current git checkout module explains.
func gitExplainTx(ctx context.Context, tx *sql.Tx, host string) ([]string, error) {
	return queryStrings(ctx, tx, `SELECT path FROM git_checkouts WHERE host=? AND module_repo<>'' AND seen_at<>'' ORDER BY path`, host)
}

// ExpireGitCheckouts marks the checkout lists that were reported before the time as old (seen_at = ""): their modules are
// no longer covered and explain no path. The rows stay (main software reads them) until the host reports again or leaves.
func (s *Store) ExpireGitCheckouts(ctx context.Context, before time.Time) error {
	return s.updateGitCheckouts(ctx, `seen_at<>'' AND julianday(seen_at)<julianday(?1)`, `seen_at=''`, before.UTC().Format(time.RFC3339Nano))
}

// DisableGitModules removes the module role of every stored checkout: with [mainsoftware] git_checkouts off the lists are
// not read any more, so nothing may rest on them. The next collection after it is turned on again sets the role.
func (s *Store) DisableGitModules(ctx context.Context) error {
	return s.updateGitCheckouts(ctx, `module_repo<>''`, `module_repo=''`)
}

// updateGitCheckouts changes the checkout rows that match where and counts the unknown software of their hosts again.
// where and set are constants of this file.
func (s *Store) updateGitCheckouts(ctx context.Context, where, set string, args ...any) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	hosts, err := queryAllTx(ctx, tx, `SELECT DISTINCT host FROM git_checkouts WHERE `+where+` ORDER BY host`, // #nosec G202 -- constant fragments, every value is bound
		func(r *sql.Rows, v *string) error { return r.Scan(v) }, args...)
	if err != nil || len(hosts) == 0 {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE git_checkouts SET `+set+` WHERE `+where, args...); err != nil { // #nosec G202 -- constant fragments, every value is bound
		return err
	}
	if err := s.refreshRollups(ctx, tx, hosts, partInv); err != nil {
		return err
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
	return queryAllPtrs(ctx, s.db, `SELECT path,remote,head,describe,commit_date FROM git_checkouts WHERE host=? ORDER BY path`,
		func(c *inventory.GitCheckout) []any {
			return []any{&c.Path, &c.Remote, &c.Head, &c.Describe, &c.CommitDate}
		}, host)
}

type mainRow struct{ host, kind, ref, repo, manual, by, at, vat string }

func (s *Store) mainRows(ctx context.Context, where string, args ...any) ([]mainRow, error) {
	return queryAllPtrs(ctx, s.db, `SELECT host,kind,ref,repo,version_manual,confirmed_by,confirmed_at,version_at FROM main_software `+where+` ORDER BY host,kind,ref`,
		func(m *mainRow) []any {
			return []any{&m.host, &m.kind, &m.ref, &m.repo, &m.manual, &m.by, &m.at, &m.vat}
		}, args...)
}

// MainRepos returns the repositories of the counted main software (for the release check): every confirmed
// one, then the automatically detected ones, up to MaxMainSoftware repositories in all.
func (s *Store) MainRepos(ctx context.Context) ([]string, error) {
	repos, err := queryStrings(ctx, s.db, `SELECT DISTINCT repo FROM main_software WHERE repo<>'' ORDER BY repo`)
	if err != nil {
		return nil, err
	}
	all, err := s.MainSoftwareAll(ctx)
	if err != nil {
		return nil, err
	}
	for _, m := range all {
		if m.Auto && len(repos) < MaxMainSoftware && !slices.Contains(repos, m.Repo) {
			repos = append(repos, m.Repo)
		}
	}
	return repos, nil
}

func mainKey(host, kind, ref string) string { return host + "\x00" + kind + "\x00" + ref }

// detectMain returns the git checkouts and the containers with a version (tag or label) of the hosts that where (a
// constant condition on the column host) selects, with the repository that the data gives. Auto and Rejected
// are set; entries that an admin confirmed are included (the caller drops them).
func (s *Store) detectMain(ctx context.Context, where string, args ...any) ([]MainSoftware, error) {
	rej, err := queryStrings(ctx, s.db, `SELECT host||char(0)||kind||char(0)||ref FROM main_software_rejected WHERE `+where, args...) // #nosec G202 -- constant condition, every value is bound
	if err != nil {
		return nil, err
	}
	rejected := map[string]bool{}
	for _, k := range rej {
		rejected[k] = true
	}
	var out []MainSoftware
	add := func(m MainSoftware, d *hostMainData, reliable bool) {
		d.fill(&m, "")
		m.Rejected = rejected[mainKey(m.Host, m.Kind, m.Ref)]
		m.Auto = reliable && !m.Rejected && m.Compare != ""
		out = append(out, m)
	}
	type checkout struct {
		host            string
		c               inventory.GitCheckout
		public, current bool
	}
	cs, err := queryAll(ctx, s.db, `SELECT host,path,remote,describe,public_remote,seen_at<>'' AND module_repo<>'' FROM git_checkouts WHERE `+where+` ORDER BY host,path`, // #nosec G202 -- as above
		func(r *sql.Rows, x *checkout) error {
			return r.Scan(&x.host, &x.c.Path, &x.c.Remote, &x.c.Describe, &x.public, &x.current)
		}, args...)
	if err != nil {
		return nil, err
	}
	for _, x := range cs {
		m := MainSoftware{Host: x.host, Kind: MainGit, Ref: x.c.Path, Name: mainName(MainGit, x.c.Path)}
		if r := inventory.GitHubRepoFromURL(x.c.Remote); r != "" {
			m.Repo, m.RepoHint = r, "the git remote of the checkout"
		}
		// Only a public-form origin may be named to GitHub without a decision of an admin. The list must be current
		// and git checkouts turned on (module role, see ExpireGitCheckouts and DisableGitModules).
		add(m, &hostMainData{checkouts: map[string]inventory.GitCheckout{x.c.Path: x.c}}, m.Repo != "" && x.public && x.current)
	}
	cts, err := queryAll(ctx, s.db, `SELECT host,name,image_ref,image_source,image_version FROM containers WHERE `+where+` ORDER BY host,name`, // #nosec G202 -- as above
		func(r *sql.Rows, x *[5]string) error { return r.Scan(&x[0], &x[1], &x[2], &x[3], &x[4]) }, args...)
	if err != nil {
		return nil, err
	}
	for _, c := range cts {
		ct := hostContainer{ref: c[2], label: c[4]}
		if _, from := ct.version(); from == "" {
			continue
		}
		m := MainSoftware{Host: c[0], Kind: MainDocker, Ref: c[1], Name: c[1]}
		label := inventory.GitHubRepoFromURL(c[3])
		if label != "" {
			m.Repo, m.RepoHint = label, "the image label org.opencontainers.image.source"
		} else if r := inventory.ImageRepoGuess(c[2]); r != "" {
			m.Repo, m.RepoHint = r, "the image name (a guess)"
		}
		add(m, &hostMainData{containers: map[string]hostContainer{c[1]: ct}}, label != "")
	}
	return out, nil
}

// countedMain returns the confirmed and the automatically detected main software of the hosts that where selects.
func (s *Store) countedMain(ctx context.Context, where string, args ...any) ([]MainSoftware, error) {
	rows, err := s.mainRows(ctx, `WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	out, err := s.resolveMain(ctx, rows)
	if err != nil {
		return nil, err
	}
	found, err := s.detectMain(ctx, where, args...)
	if err != nil {
		return nil, err
	}
	rels, err := s.Releases(ctx)
	if err != nil {
		return nil, err
	}
	done := map[string]bool{}
	for _, m := range out {
		done[mainKey(m.Host, m.Kind, m.Ref)] = true
	}
	for _, m := range found {
		if !m.Auto || done[mainKey(m.Host, m.Kind, m.Ref)] {
			continue
		}
		if rel, ok := rels[m.Repo]; ok {
			m.Release = &rel
		}
		out = append(out, m)
	}
	return out, nil
}

// MainPending is the number of detected applications of a host that wait for a repository confirmation.
type MainPending struct {
	Host string
	N    int
}

// MainSoftwarePending counts, per host in sc, the detected items that are neither confirmed, counted
// automatically nor rejected.
func (s *Store) MainSoftwarePending(ctx context.Context, sc Scope) ([]MainPending, error) {
	where := hostScopeSQL("host", "?1")
	found, err := s.detectMain(ctx, where, sc.json())
	if err != nil {
		return nil, err
	}
	rows, err := s.mainRows(ctx, `WHERE `+where, sc.json())
	if err != nil {
		return nil, err
	}
	done := map[string]bool{}
	for _, r := range rows {
		done[mainKey(r.host, r.kind, r.ref)] = true
	}
	n := map[string]int{}
	for _, m := range found {
		if !m.Auto && !m.Rejected && !done[mainKey(m.Host, m.Kind, m.Ref)] {
			n[m.Host]++
		}
	}
	// vendor packages (never counted automatically)
	pkgs, err := queryAll(ctx, s.db, `SELECT o.host,o.name FROM out_of_distro o JOIN hosts h ON h.name=o.host WHERE h.origin_state='ok' AND `+hostScopeSQL("o.host", "?1")+
		` AND EXISTS(SELECT 1 FROM packages p WHERE p.host=o.host AND p.name=o.name)`,
		func(r *sql.Rows, x *[2]string) error { return r.Scan(&x[0], &x[1]) }, sc.json())
	if err != nil {
		return nil, err
	}
	for _, p := range pkgs {
		if !done[mainKey(p[0], MainPkg, p[1])] {
			n[p[0]]++
		}
	}
	out := make([]MainPending, 0, len(n))
	for h, c := range n {
		out = append(out, MainPending{h, c})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out, nil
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
	containers map[string]hostContainer // by name
	pkgs       map[string]string        // name -> installed version
	outside    map[string]bool          // vendor packages (not from the distribution archive)
	cands      map[string]string        // name -> candidate
	candOK     bool
	fixed      map[string][]string // name -> fixed versions of open findings
}

// hostContainer is the data of one container that main software reads.
type hostContainer struct{ ref, label string }

// version returns the version of the container and where it comes from ("" = no version). The tag wins; the
// image label counts only when the tag is no version.
func (c hostContainer) version() (v, from string) {
	if v, ok := inventory.ImageVersion(c.ref); ok {
		return v, VersionFromTag
	}
	if v, ok := inventory.LabelVersion(c.label); ok {
		return v, VersionFromLabel
	}
	return "", ""
}

func (s *Store) loadHostMain(ctx context.Context, host string) (*hostMainData, error) {
	d := &hostMainData{checkouts: map[string]inventory.GitCheckout{}, containers: map[string]hostContainer{}, pkgs: map[string]string{},
		outside: map[string]bool{}, fixed: map[string][]string{}}
	cs, err := s.GitCheckouts(ctx, host)
	if err != nil {
		return nil, err
	}
	for _, c := range cs {
		d.checkouts[c.Path] = c
	}
	cts, err := queryAll(ctx, s.db, `SELECT name,image_ref,image_version FROM containers WHERE host=? ORDER BY name`,
		func(r *sql.Rows, x *[3]string) error { return r.Scan(&x[0], &x[1], &x[2]) }, host)
	if err != nil {
		return nil, err
	}
	for _, c := range cts {
		d.containers[c[0]] = hostContainer{ref: c[1], label: c[2]}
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
		m.Detail = c.ref
		v, from := c.version()
		if manual != "" && from != VersionFromTag {
			v, from = manual, VersionFromAdmin // wins over the label, which can come from the base image
		}
		if ok && from != "" {
			m.Installed, m.Compare, m.VersionFrom = v, v, from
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

// MainSoftwareScoped returns the counted main software (confirmed or detected automatically) of the hosts in
// sc, with versions and releases.
func (s *Store) MainSoftwareScoped(ctx context.Context, sc Scope) ([]MainSoftware, error) {
	return s.countedMain(ctx, hostScopeSQL("host", "?1"), sc.json())
}

// MainSoftwareAll returns the counted main software of every host (the release check and the notices).
func (s *Store) MainSoftwareAll(ctx context.Context) ([]MainSoftware, error) {
	return s.countedMain(ctx, `host IN (SELECT name FROM hosts)`)
}

// HostMainSoftware returns, for a host in sc, the counted entries (confirmed or detected automatically) and the
// other detected candidates. A candidate carries a repository SUGGESTION where the data gives one; it counts for
// nothing until an admin confirms it. ok is false when the host is not visible.
func (s *Store) HostMainSoftware(ctx context.Context, sc Scope, host string) (counted, candidates []MainSoftware, ok bool, err error) {
	if ok, err = s.hostInScope(ctx, sc, host); err != nil || !ok {
		return nil, nil, false, err
	}
	if counted, err = s.countedMain(ctx, `host=?1`, host); err != nil {
		return nil, nil, false, err
	}
	done := map[string]bool{}
	for _, c := range counted {
		done[mainKey(host, c.Kind, c.Ref)] = true
	}
	found, err := s.detectMain(ctx, `host=?1`, host)
	if err != nil {
		return nil, nil, false, err
	}
	add := func(m MainSoftware) {
		if !done[mainKey(host, m.Kind, m.Ref)] {
			m.Host, m.Present = host, true
			candidates = append(candidates, m)
		}
	}
	for _, m := range found {
		add(m)
	}
	d, err := s.loadHostMain(ctx, host)
	if err != nil {
		return nil, nil, false, err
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
	return counted, candidates, true, nil
}

func (s *Store) hostInScope(ctx context.Context, sc Scope, host string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosts WHERE name=?1 AND `+hostScopeSQL("name", "?2"), host, sc.json()).Scan(&n)
	return n > 0, err
}

// ConfirmMainSoftware records "this is the main software of host" for the item (kind, ref) and its repository.
// The caller decides who may call this (a global admin, as for the application mappings). A detected item
// (git, docker, pkg) must exist on the host; a manual entry needs a valid name, a version that can be
// compared, and a repository. repo may be empty only for kind pkg (classified by version number only). A
// container may carry a version too: it replaces the version of the image label (not of the tag). An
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
	switch kind {
	case MainGit, MainDocker, MainPkg:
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
		if err := tx.QueryRowContext(ctx, mainItemSQL[kind], host, ref).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return ErrNoSuggestion
		}
		if kind != MainDocker {
			version = ""
		}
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
	if _, err := tx.ExecContext(ctx, `DELETE FROM main_software_rejected WHERE host=? AND kind=? AND ref=?`, host, kind, ref); err != nil {
		return err
	}
	if err := s.appendAuditTx(ctx, tx, actor, "main_software_confirm", host, "kind="+kind+" ref="+ref+" repo="+repo+" version="+version); err != nil {
		return err
	}
	return tx.Commit()
}

// mainItemSQL counts the detected item (host, ref) of a kind.
var mainItemSQL = map[string]string{
	MainGit:    `SELECT COUNT(*) FROM git_checkouts WHERE host=?1 AND path=?2`,
	MainDocker: `SELECT COUNT(*) FROM containers WHERE host=?1 AND name=?2`,
	MainPkg:    `SELECT COUNT(*) FROM packages WHERE host=?1 AND name=?2`,
}

// UnconfirmMainSoftware removes a confirmed entry, or rejects an automatically detected one (it is no longer
// checked or announced). A git checkout or a container is remembered as rejected, so it does not count again
// until an admin confirms it.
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
	removed, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if kind == MainGit || kind == MainDocker {
		if removed == 0 {
			if err := tx.QueryRowContext(ctx, mainItemSQL[kind], host, ref).Scan(&removed); err != nil {
				return err
			}
		}
		if removed > 0 {
			if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO main_software_rejected(host,kind,ref,rejected_by,rejected_at) VALUES (?,?,?,?,?)`,
				host, kind, ref, actor, s.ts()); err != nil {
				return err
			}
		}
	}
	if removed == 0 {
		return ErrNoSuggestion
	}
	if err := s.appendAuditTx(ctx, tx, actor, "main_software_remove", host, "kind="+kind+" ref="+strings.TrimSpace(ref)); err != nil {
		return err
	}
	return tx.Commit()
}
