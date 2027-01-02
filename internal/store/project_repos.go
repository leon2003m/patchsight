package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"patchsight/internal/inventory"
)

// Own projects in private repositories ([project_repos], docs/CONFIG.md). A project link says that a host runs a
// repository; its dependencies are matched by the vulnerability scan of the host together with its language packages.
// The link is a software module. It is covered only when the lock files were read completely and the stored findings
// of the host include them; everything else is "detected, not covered" with the reason.

// ModSourceRepo is the source of a module that is a project from a private repository.
const ModSourceRepo = "private-repo"

// Sources of a project link.
const (
	LinkCheckout = "checkout"
	LinkConfig   = "config"
)

// ProjectDep is one dependency of a lock file (File is the path in the repository).
type ProjectDep struct {
	Ecosystem string `json:"e"`
	Name      string `json:"n"`
	Version   string `json:"v"`
	File      string `json:"f"`
}

// ProjectLink is one repository on one host.
type ProjectLink struct {
	Host, Repo, Path, Source string
	Head, Version            string
	Want, Ref, Note, Reason  string
	Files                    []string
	Deps                     []ProjectDep
	ReadAt                   string
}

// ProjectMark names the dependencies that went into a scan.
type ProjectMark struct{ Repo, Path, Digest string }

func depsDigest(deps []ProjectDep) (string, string) {
	if deps == nil {
		deps = []ProjectDep{}
	}
	b, _ := json.Marshal(deps) // strings only: always marshals
	sum := sha256.Sum256(b)
	return string(b), hex.EncodeToString(sum[:])
}

// ProjectLinks returns all links.
func (s *Store) ProjectLinks(ctx context.Context) ([]ProjectLink, error) {
	type row struct {
		ProjectLink
		files, deps string
	}
	rows, err := queryAllPtrs(ctx, s.q(), `SELECT host,repo,path,source,head,version,want,ref,note,reason,files,deps,read_at FROM project_links ORDER BY host,repo,path`,
		func(r *row) []any {
			return []any{&r.Host, &r.Repo, &r.Path, &r.Source, &r.Head, &r.Version, &r.Want, &r.Ref, &r.Note, &r.Reason, &r.files, &r.deps, &r.ReadAt}
		})
	if err != nil {
		return nil, err
	}
	out := make([]ProjectLink, len(rows))
	for i, r := range rows {
		if err := json.Unmarshal([]byte(r.files), &r.ProjectLink.Files); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(r.deps), &r.ProjectLink.Deps); err != nil {
			return nil, err
		}
		out[i] = r.ProjectLink
	}
	return out, nil
}

// SaveProjectLinks makes the stored links equal to links. The mark of the last scan of a link stays.
func (s *Store) SaveProjectLinks(ctx context.Context, links []ProjectLink) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	keep := map[[3]string]bool{}
	for _, l := range links {
		keep[[3]string{l.Host, l.Repo, l.Path}] = true
		files, _ := json.Marshal(append([]string{}, l.Files...))
		deps, digest := depsDigest(l.Deps)
		if _, err := tx.ExecContext(ctx, `INSERT INTO project_links(host,repo,path,source,head,version,want,ref,note,reason,files,deps,digest,read_at)
VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(host,repo,path) DO UPDATE SET source=excluded.source,head=excluded.head,version=excluded.version,want=excluded.want,ref=excluded.ref,
note=excluded.note,reason=excluded.reason,files=excluded.files,deps=excluded.deps,digest=excluded.digest,read_at=excluded.read_at`,
			l.Host, l.Repo, l.Path, l.Source, l.Head, l.Version, l.Want, l.Ref, l.Note, l.Reason, string(files), deps, digest, l.ReadAt); err != nil {
			return err
		}
	}
	old, err := queryAllTx(ctx, tx, `SELECT host,repo,path FROM project_links`,
		func(r *sql.Rows, k *[3]string) error { return r.Scan(&k[0], &k[1], &k[2]) })
	if err != nil {
		return err
	}
	for _, k := range old {
		if !keep[k] {
			if _, err := tx.ExecContext(ctx, `DELETE FROM project_links WHERE host=? AND repo=? AND path=?`, k[0], k[1], k[2]); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// ProjectDeps returns the dependencies of the projects that host runs, in the form of language packages (Path is the
// lock file below the project path), and the marks to set once a scan with them is stored.
func (s *Store) ProjectDeps(ctx context.Context, host string) ([]inventory.LangPackage, []ProjectMark, error) {
	type row struct{ repo, path, deps, digest string }
	rows, err := queryAllPtrs(ctx, s.q(), `SELECT repo,path,deps,digest FROM project_links WHERE host=? ORDER BY repo,path`,
		func(r *row) []any { return []any{&r.repo, &r.path, &r.deps, &r.digest} }, host)
	if err != nil {
		return nil, nil, err
	}
	var out []inventory.LangPackage
	var marks []ProjectMark
	for _, r := range rows {
		var deps []ProjectDep
		if err := json.Unmarshal([]byte(r.deps), &deps); err != nil {
			return nil, nil, err
		}
		for _, d := range deps {
			out = append(out, inventory.LangPackage{Ecosystem: d.Ecosystem, Name: d.Name, Version: d.Version, Path: strings.TrimSuffix(r.path, "/") + "/" + d.File, Count: 1})
		}
		marks = append(marks, ProjectMark{Repo: r.repo, Path: r.path, Digest: r.digest})
	}
	return out, marks, nil
}

// MarkProjectsScanned records that the stored findings of host include these dependencies.
func (s *Store) MarkProjectsScanned(ctx context.Context, host string, marks []ProjectMark) error {
	for _, m := range marks {
		if _, err := s.db.ExecContext(ctx, `UPDATE project_links SET scanned_digest=?4 WHERE host=?1 AND repo=?2 AND path=?3 AND digest=?4 AND scanned_digest<>?4`,
			host, m.Repo, m.Path, m.Digest); err != nil {
			return err
		}
	}
	return nil
}

// ProjectHostPaths returns the hosts that have something at path or below it (a checkout, a language package or unknown
// software), or, with module, the hosts that report a software module of that identity, with the path of each.
func (s *Store) ProjectHostPaths(ctx context.Context, path, module string) (map[string]string, error) {
	type row struct{ host, path string }
	q := `SELECT host,path FROM lang_packages WHERE role='app' AND name=?1 ORDER BY host,path`
	arg := module
	if module == "" {
		// substr, not LIKE: "_" and "%" are ordinary characters of a path
		const under = ` WHERE path=?1 OR substr(path,1,length(?1)+1)=?1||'/'`
		q = `SELECT host,?1 FROM git_checkouts` + under + ` UNION SELECT host,?1 FROM lang_packages` + under + ` UNION SELECT host,?1 FROM unmanaged` + under
		arg = strings.TrimRight(path, "/")
	}
	rows, err := queryAllPtrs(ctx, s.q(), q, func(r *row) []any { return []any{&r.host, &r.path} }, arg)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, r := range rows {
		if _, ok := out[r.host]; !ok {
			out[r.host] = r.path
		}
	}
	return out, nil
}

// ProjectHosts returns the given hosts that exist.
func (s *Store) ProjectHosts(ctx context.Context, names []string) ([]string, error) {
	all, err := queryStrings(ctx, s.q(), `SELECT name FROM hosts ORDER BY name`)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(all, func(h string) bool { return !slices.Contains(names, h) }), nil
}

// ProjectCheckouts returns the checkouts of all hosts, also expired ones (their links stay and are not covered).
func (s *Store) ProjectCheckouts(ctx context.Context) ([]HostCheckout, error) {
	return queryAllPtrs(ctx, s.q(), `SELECT g.host,g.path,g.remote,g.head,g.describe,g.commit_date FROM git_checkouts g JOIN hosts h ON h.name=g.host ORDER BY g.host,g.path`,
		func(c *HostCheckout) []any {
			return []any{&c.Host, &c.Path, &c.Remote, &c.Head, &c.Describe, &c.CommitDate}
		})
}

// HostCheckout is a git checkout with its host.
type HostCheckout struct {
	Host string
	inventory.GitCheckout
}

// ClearProjectLinks removes every link ([project_repos] is off): the next scan drops their findings.
func (s *Store) ClearProjectLinks(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM project_links`)
	return err
}

type projectRow struct {
	host, repo, path, source, head, version, ref, note, reason, files, deps, digest, scanned string
	readAt, langState, osID, limits                                                          string
	scanOK, current                                                                          bool
}

// projectCoverMaxAge is the age from which the last read of a repository covers nothing: the longest refresh
// (24h, [project_repos]) plus time for one round of reads.
const projectCoverMaxAge = 26 * time.Hour

// projectView builds the module of one link: evidence, coverage and reason.
func projectView(p projectRow, now time.Time) SoftwareModule {
	m := SoftwareModule{Host: p.host, Source: ModSourceRepo, Identity: p.repo, Version: p.version, Path: p.path, Coverage: ModNotCovered}
	if m.Version == "" {
		m.Version = VersionNotKnown
	}
	var files []string
	_ = json.Unmarshal([]byte(p.files), &files)
	how := "named in [project_repos]"
	if p.source == LinkCheckout {
		how = "the origin of the git checkout"
	}
	m.Evidence = fmt.Sprintf("Repository %s (%s)", p.repo, how)
	if p.ref != "" {
		m.Evidence += ", lock files read at " + p.ref + ": " + strings.Join(files, ", ")
	}
	var reasons []string
	if p.reason != "" {
		reasons = append(reasons, p.reason)
	}
	if p.note != "" { // the version that runs is not known
		reasons = append(reasons, p.note)
	}
	if at, err := time.Parse(time.RFC3339, p.readAt); err != nil || now.Sub(at) > projectCoverMaxAge {
		reasons = append(reasons, "the repository was not read in the last 26 hours")
	}
	if !p.current {
		reasons = append(reasons, "the git checkout changed or its list is old since the repository was read")
	}
	os := inventory.OS{ID: p.osID}
	switch {
	case p.digest == "" || len(files) == 0:
		if p.reason == "" {
			reasons = append(reasons, "no lock file was read")
		}
	case p.osID == inventory.OSAlpine || os.IsArch():
		reasons = append(reasons, "the vulnerability scan of this OS does not match language packages")
	case p.langState != StateOK:
		reasons = append(reasons, "the language inventory of the host is not current, so its scan does not include the project")
	case !p.scanOK || p.scanned != p.digest:
		reasons = append(reasons, "no successful vulnerability scan with these dependencies yet")
	case slices.Contains(splitItems(p.limits), LimitFindingsCapped) || slices.Contains(splitItems(p.limits), LimitFindingsRejected):
		reasons = append(reasons, "the scan of the host dropped findings")
	}
	if len(reasons) == 0 {
		m.Coverage = ModCovered
		m.Reason = "the dependencies of " + strings.Join(files, ", ") + " at " + p.ref + " are matched by the vulnerability scan"
	} else {
		m.Reason = strings.Join(reasons, "; ")
	}
	return m
}

// VersionNotKnown is the version of a project whose running version is not known.
const VersionNotKnown = "unknown"

// projectRows reads the project links of the hosts in sc (one host when host is not ""). Without withDeps, deps is
// left empty.
func (s *Store) projectRows(ctx context.Context, sc Scope, host string, withDeps bool) ([]projectRow, error) {
	return queryAllPtrs(ctx, s.q(), `SELECT p.host,p.repo,p.path,p.source,p.head,p.version,p.ref,p.note,p.reason,p.files,CASE WHEN ?3 THEN p.deps ELSE '[]' END,p.digest,p.scanned_digest,p.read_at,
 h.lang_state,h.os_id,COALESCE(sc.limits,''),COALESCE(sc.ok,0),
 p.source<>'checkout' OR EXISTS(SELECT 1 FROM git_checkouts g WHERE g.host=p.host AND g.path=p.path AND g.head=p.head AND g.seen_at<>'')
FROM project_links p JOIN hosts h ON h.name=p.host LEFT JOIN scan_state sc ON sc.host=p.host
WHERE (?2='' OR p.host=?2) AND `+hostScopeSQL("p.host", "?1")+` ORDER BY p.host,p.repo,p.path`,
		func(p *projectRow) []any {
			return []any{&p.host, &p.repo, &p.path, &p.source, &p.head, &p.version, &p.ref, &p.note, &p.reason, &p.files, &p.deps, &p.digest, &p.scanned, &p.readAt,
				&p.langState, &p.osID, &p.limits, &p.scanOK, &p.current}
		}, sc.json(), host, withDeps)
}

// DoctorProjectLink is one project link as `patchsight doctor` reports it.
type DoctorProjectLink struct {
	Host, Repo, Path string
	ReadAt           string // last read attempt, "" = never
	Files, Deps      int
	Scanned          bool // a scan included these dependencies
	Covered          bool // as on the module pages
	Reason           string
}

// doctorProjectLinks lists the project links of all hosts.
func (s *Store) doctorProjectLinks(ctx context.Context) ([]DoctorProjectLink, error) {
	rows, err := s.projectRows(ctx, AllScope, "", true)
	if err != nil {
		return nil, err
	}
	out := make([]DoctorProjectLink, 0, len(rows))
	for _, p := range rows {
		var files []string
		var deps []ProjectDep
		if err := json.Unmarshal([]byte(p.files), &files); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(p.deps), &deps); err != nil {
			return nil, err
		}
		m := projectView(p, s.now())
		out = append(out, DoctorProjectLink{Host: p.host, Repo: p.repo, Path: p.path, ReadAt: p.readAt, Files: len(files), Deps: len(deps),
			Scanned: p.digest != "" && p.scanned == p.digest, Covered: m.Coverage == ModCovered, Reason: m.Reason})
	}
	return out, nil
}

// projectModules lists the project links of the hosts in sc (one host when host is not ""). With counts, Open is set.
func (s *Store) projectModules(ctx context.Context, sc Scope, host string, counts bool) ([]SoftwareModule, error) {
	rows, err := s.projectRows(ctx, sc, host, counts)
	if err != nil {
		return nil, err
	}
	out := make([]SoftwareModule, 0, len(rows))
	// The rows are ordered by host: the findings of a host are read once for all its links.
	var findings []Finding
	var findingsOf string
	for _, p := range rows {
		m := projectView(p, s.now())
		if counts && p.deps != "[]" {
			if findingsOf != p.host {
				if findings, err = s.projectHostFindings(ctx, p.host); err != nil {
					return nil, err
				}
				findingsOf = p.host
			}
			fs, err := matchProjectFindings(findings, p.deps)
			if err != nil {
				return nil, err
			}
			m.Open = len(fs)
		}
		out = append(out, m)
	}
	return out, nil
}

// projectHostFindings are the open findings of host that the dependencies of a project can have.
func (s *Store) projectHostFindings(ctx context.Context, host string) ([]Finding, error) {
	return queryAll(ctx, s.q(), `SELECT `+findingCols+` FROM findings WHERE host=?1 AND ecosystem NOT IN ('os',?2) AND NOT `+activeNotAffectedSQL("?3")+findingOrder,
		scanFinding, host, EcoGitHubRepo, s.nowStr())
}

// matchProjectFindings returns the findings of all for the dependencies of a link (deps is the stored JSON). all is
// not changed.
func matchProjectFindings(all []Finding, deps string) ([]Finding, error) {
	var ds []ProjectDep
	if err := json.Unmarshal([]byte(deps), &ds); err != nil || len(ds) == 0 {
		return nil, err
	}
	key := func(eco, name, ver string) [3]string {
		if eco == inventory.EcoPyPI {
			name = inventory.PyPIName(name)
		}
		return [3]string{eco, strings.ToLower(name), strings.TrimPrefix(ver, "v")}
	}
	want := make(map[[3]string]bool, len(ds))
	for _, d := range ds {
		want[key(d.Ecosystem, d.Name, d.Version)] = true
	}
	var out []Finding
	for _, f := range all {
		if want[key(f.Ecosystem, f.Pkg, f.Installed)] {
			out = append(out, f)
		}
	}
	return out, nil
}

// projectDepsJSON reads the stored dependencies of one link.
func (s *Store) projectDepsJSON(ctx context.Context, host, repo, path string) (string, error) {
	out, err := queryStrings(ctx, s.q(), `SELECT deps FROM project_links WHERE host=? AND repo=? AND path=?`, host, repo, path)
	if err != nil || len(out) == 0 {
		return "[]", err
	}
	return out[0], nil
}
