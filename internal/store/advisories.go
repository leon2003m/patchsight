package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"time"
)

// EcoGitHubRepo is the ecosystem of findings matched from the published
// advisories of a mapped GitHub repository. They are replaced only by the
// advisory matcher (SaveAdvisoryMatches), never by a Trivy scan, and never
// become fix proposals (only EcoOS does).
const EcoGitHubRepo = "github-repo"

// AdvisoryVuln is one vulnerable range of an advisory with its patched versions.
type AdvisoryVuln struct {
	Range   string `json:"range"`
	Patched string `json:"patched"`
}

// Advisory is a published, non-withdrawn security advisory of a repository.
// All text is untrusted.
type Advisory struct {
	Repo, GHSA, CVE, Summary, Severity, URL string
	Vulns                                   []AdvisoryVuln
}

// AdvisorySource is the fetch state of one repository.
type AdvisorySource struct {
	Repo    string
	LastTry string // RFC3339Nano
	LastOK  string // "" = never succeeded
	OK      bool   // the last attempt succeeded
	Error   string
}

// ReviewItem is an advisory that could not be decided for an installed
// application (it is neither a finding nor "not affected").
type ReviewItem struct {
	Host, App, Version string
	GHSA               string // "" = the installed version cannot be compared
	Reason, Title, URL string
}

// AdvisoryPolicy is the admin's configuration as far as coverage needs it.
// Apps maps a composer root package name to its repository. A zero policy
// (disabled) never marks an application as covered.
type AdvisoryPolicy struct {
	Enabled  bool
	Interval time.Duration
	Apps     map[string]string
	// DetectRepos shows verified repository suggestions on the host page;
	// UpdateCheck shows update notices. Neither changes coverage or findings.
	DetectRepos bool
	UpdateCheck bool
}

// SetAdvisoryPolicy sets the advisory configuration. Call it once at startup.
func (s *Store) SetAdvisoryPolicy(p AdvisoryPolicy) {
	s.advisories = p
	if s.reader != nil {
		s.reader.advisories = p
	}
}

// AdvisoryPolicy returns the configured policy.
func (s *Store) AdvisoryPolicy() AdvisoryPolicy { return s.advisories }

// staleFactor: a repository's data is fresh while its last success is younger
// than staleFactor * interval.
const staleFactor = 2

// SaveAdvisories replaces the advisories of a repository and records a
// successful fetch, atomically.
func (s *Store) SaveAdvisories(ctx context.Context, repo string, advs []Advisory) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM advisories WHERE repo=?`, repo); err != nil {
		return err
	}
	for _, a := range advs {
		vj, err := json.Marshal(a.Vulns)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT OR REPLACE INTO advisories(repo,ghsa,cve,summary,severity,url,vulns) VALUES (?,?,?,?,?,?,?)`,
			repo, a.GHSA, a.CVE, a.Summary, a.Severity, a.URL, string(vj)); err != nil {
			return err
		}
	}
	now := s.ts()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO advisory_sources(repo,last_try,last_ok,ok,error) VALUES (?,?,?,1,'')
		 ON CONFLICT(repo) DO UPDATE SET last_try=excluded.last_try, last_ok=excluded.last_ok, ok=1, error=''`,
		repo, now, now); err != nil {
		return err
	}
	return tx.Commit()
}

// SaveAdvisoryFailure records a failed fetch. The last known advisories and
// the time of the last success stay.
func (s *Store) SaveAdvisoryFailure(ctx context.Context, repo, msg string) error {
	if len(msg) > 300 {
		msg = msg[:300]
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO advisory_sources(repo,last_try,last_ok,ok,error) VALUES (?,?,'',0,?)
		 ON CONFLICT(repo) DO UPDATE SET last_try=excluded.last_try, ok=0, error=excluded.error`,
		repo, s.ts(), msg)
	return err
}

// AdvisorySources returns the fetch state of every repository, by repository.
func (s *Store) AdvisorySources(ctx context.Context) (map[string]AdvisorySource, error) {
	rows, err := queryAll(ctx, s.q(), `SELECT repo,last_try,last_ok,ok,error FROM advisory_sources`,
		func(r *sql.Rows, a *AdvisorySource) error {
			return r.Scan(&a.Repo, &a.LastTry, &a.LastOK, &a.OK, &a.Error)
		})
	out := make(map[string]AdvisorySource, len(rows))
	for _, a := range rows {
		out[a.Repo] = a
	}
	return out, err
}

// RepoAdvisories returns the stored advisories of a repository, by id.
func (s *Store) RepoAdvisories(ctx context.Context, repo string) ([]Advisory, error) {
	return queryAll(ctx, s.q(), `SELECT repo,ghsa,cve,summary,severity,url,vulns FROM advisories WHERE repo=? ORDER BY ghsa`,
		func(r *sql.Rows, a *Advisory) error {
			var vj string
			if err := r.Scan(&a.Repo, &a.GHSA, &a.CVE, &a.Summary, &a.Severity, &a.URL, &vj); err != nil {
				return err
			}
			return json.Unmarshal([]byte(vj), &a.Vulns)
		}, repo)
}

// AppInstance is a detected application on a host with a known inventory. In
// the result of NotCoveredAppsScoped it can also be a "lockfile not scanned"
// marker (Unparsed): then Ecosystem is cargo, golang or maven, Name and Version
// are the marker values and Path is the file that was not read.
type AppInstance struct {
	Host, Name, Version, Path string
	Ecosystem                 string // "composer" for an application; the lockfile ecosystem for a marker
	Unparsed                  bool
	// Unreadable: a path the agent could not read (no permission), not scanned. Ecosystem is then the
	// Zabbix item key of the helper, Path the path; Name and Version are empty.
	Unreadable bool
}

// AppInstances lists the applications (composer root packages) of all hosts
// whose language inventory is currently known.
func (s *Store) AppInstances(ctx context.Context) ([]AppInstance, error) {
	return queryAll(ctx, s.q(), `SELECT host,name,version,path FROM lang_packages
WHERE `+appRow+` AND host IN (SELECT name FROM hosts WHERE lang_state='ok') ORDER BY host,name,version`,
		func(r *sql.Rows, a *AppInstance) error { return r.Scan(&a.Host, &a.Name, &a.Version, &a.Path) })
}

// SaveAdvisoryMatches replaces all advisory findings and review items of the
// hosts whose language inventory is known (for the others the last known ones
// stay, like language findings) in one transaction. Findings of hosts that are
// gone are dropped. first_seen is kept for findings that were already present.
func (s *Store) SaveAdvisoryMatches(ctx context.Context, fs []Finding, rs []ReviewItem) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	type key struct{ host, pkg, installed, id string }
	first, err := loadFirstSeen(ctx, tx, `SELECT host,pkg,installed,vuln_id,first_seen FROM findings WHERE ecosystem=?`,
		func(r *sql.Rows, k *key, ts *string) error { return r.Scan(&k.host, &k.pkg, &k.installed, &k.id, ts) }, EcoGitHubRepo)
	if err != nil {
		return err
	}
	touched := map[string]bool{} // the hosts whose advisory findings were or are now stored
	for k := range first {
		touched[k.host] = true
	}
	for _, f := range fs {
		touched[f.Host] = true
	}
	hs := make([]string, 0, len(touched))
	for h := range touched {
		hs = append(hs, h)
	}
	const keep = ` host IN (SELECT name FROM hosts WHERE lang_state<>'ok')`
	if _, err := tx.ExecContext(ctx, `DELETE FROM findings WHERE ecosystem=? AND host IN (SELECT value FROM json_each(?)) AND NOT`+keep, EcoGitHubRepo, hostsJSON(hs)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM advisory_review WHERE NOT`+keep); err != nil {
		return err
	}
	now := s.ts()
	for _, f := range fs {
		ts := first[key{f.Host, f.Pkg, f.Installed, f.VulnID}]
		if ts == "" {
			ts = now
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT OR REPLACE INTO findings(host,ecosystem,pkg,installed,path,vuln_id,severity,fixed_version,status,title,url,first_seen,last_seen)
			 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			f.Host, EcoGitHubRepo, f.Pkg, f.Installed, f.Path, f.VulnID, f.Severity, f.FixedVersion, f.Status, f.Title, f.URL, ts, now); err != nil {
			return err
		}
	}
	if err := s.histOnAdvisory(ctx, tx, hs); err != nil { // patch history hook
		return err
	}
	// The host-leading indexes serve the rewrite; no index leads with ecosystem.
	if err := s.refreshGroupsAndSummary(ctx, tx, `ecosystem=? AND host IN (SELECT value FROM json_each(?))`, EcoGitHubRepo, hostsJSON(hs)); err != nil {
		return err
	}
	if len(hs) > 0 {
		if err := s.refreshRollups(ctx, tx, hs, partFind|partSplit); err != nil {
			return err
		}
	}
	for _, r := range rs {
		if _, err := tx.ExecContext(ctx,
			`INSERT OR REPLACE INTO advisory_review(host,app,version,ghsa,reason,title,url) VALUES (?,?,?,?,?,?,?)`,
			r.Host, r.App, r.Version, r.GHSA, r.Reason, r.Title, r.URL); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// PruneAdvisories drops the advisories and fetch state of repositories that
// are not in keep (the mapping changed). With keep empty, everything goes,
// including all advisory findings and review items (feature disabled).
func (s *Store) PruneAdvisories(ctx context.Context, keep []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if len(keep) == 0 {
		hs, err := queryAllTx(ctx, tx, `SELECT DISTINCT host FROM findings WHERE ecosystem=?`,
			func(r *sql.Rows, v *string) error { return r.Scan(v) }, EcoGitHubRepo)
		if err != nil {
			return err
		}
		b := s.newBatch(tx)
		b.sortDefer = true // the rows are deleted below: the sort rows are rewritten after that
		g, err := loadGroupSnap(ctx, tx, `ecosystem=?1`, EcoGitHubRepo)
		if err != nil {
			return err
		}
		if err := b.addGroups(ctx, g, -1, "", b.lookupTenant(ctx)); err != nil {
			return err
		}
		if err := b.flush(ctx); err != nil {
			return err
		}
		sortKeys := b.deferred
		for _, q := range []string{`DELETE FROM advisories`, `DELETE FROM advisory_sources`, `DELETE FROM advisory_review`,
			`DELETE FROM findings WHERE ecosystem='` + EcoGitHubRepo + `'`,
			`DELETE FROM finding_groups WHERE ecosystem='` + EcoGitHubRepo + `'`,
			`DELETE FROM finding_group_counts WHERE ecosystem='` + EcoGitHubRepo + `'`,
			`DELETE FROM finding_group_status WHERE ecosystem='` + EcoGitHubRepo + `'`,
			`DELETE FROM funnel_units WHERE ecosystem='` + EcoGitHubRepo + `'`} {
			if _, err := tx.ExecContext(ctx, q); err != nil {
				return err
			}
		}
		if err := s.refreshSortKeys(ctx, tx, sortKeys); err != nil {
			return err
		}
		if len(hs) > 0 {
			if err := s.refreshRollups(ctx, tx, hs, partFind|partSplit); err != nil {
				return err
			}
		}
		return tx.Commit()
	}
	sort.Strings(keep)
	args := make([]any, len(keep))
	marks := ""
	for i, k := range keep {
		args[i] = k
		if i > 0 {
			marks += ","
		}
		marks += "?"
	}
	for _, t := range []string{"advisories", "advisory_sources"} {
		if _, err := tx.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %s WHERE repo NOT IN (%s)`, t, marks), args...); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// AppView is one detected application with its advisory coverage.
type AppView struct {
	Host, Name, Version, Path string
	Covered                   bool
	// Reasons says, one short phrase each, why the application stays not covered.
	Reasons []string
	// Review lists advisories that could not be decided; Findings the matched ones.
	Review   []ReviewItem
	Findings []Finding
	// MappingSource is MapConfig, MapConfirmed or "" (not mapped). Repo is the mapped repository.
	MappingSource, Repo string
	// Suggestions are verified candidates for an unmapped application. They count
	// for nothing until an admin confirms one.
	Suggestions []RepoSuggestion
	// Release is the latest release of the mapped repository (an update notice,
	// not a finding); nil = unknown or the check is off.
	Release *AppRelease
}

// CoveredAppKey names one covered application version for HostSoftwareFilter.CoveredApps: coverage holds per version.
func CoveredAppKey(name, version string) string { return name + "\x1f" + version }

// appViews evaluates the coverage of every detected application, or of one
// host's if host is not empty. An application is covered only if it is mapped,
// the feature is on, its version is known, its repository was fetched
// successfully within staleFactor * interval and nothing is in review.
func (s *Store) appViews(ctx context.Context, host string) ([]AppView, error) {
	apps, err := queryAll(ctx, s.q(), `SELECT host,name,version,path FROM lang_packages WHERE `+appRow+` AND (?1='' OR host=?1) ORDER BY host,name,version`,
		func(r *sql.Rows, a *AppView) error { return r.Scan(&a.Host, &a.Name, &a.Version, &a.Path) }, host)
	if err != nil || len(apps) == 0 {
		return apps, err
	}
	p := s.advisories
	eff := map[string]string{}
	var confirmed map[string]string
	var sugs map[string][]RepoSuggestion
	var rels map[string]AppRelease
	if p.Enabled {
		if confirmed, err = s.ConfirmedAppRepos(ctx); err != nil {
			return nil, err
		}
		eff = mergeMappings(p.Apps, confirmed)
		if host != "" && p.DetectRepos {
			if sugs, err = s.pendingSuggestions(ctx); err != nil {
				return nil, err
			}
		}
		if p.UpdateCheck {
			if rels, err = s.Releases(ctx); err != nil {
				return nil, err
			}
		}
	}
	var sources map[string]AdvisorySource
	var review []ReviewItem
	var matched []Finding
	if p.Enabled {
		if sources, err = s.AdvisorySources(ctx); err != nil {
			return nil, err
		}
		if review, err = s.advisoryReview(ctx, host); err != nil {
			return nil, err
		}
		if matched, err = queryAll(ctx, s.q(), `SELECT `+findingCols+` FROM findings WHERE ecosystem=?1 AND (?2='' OR host=?2) AND NOT `+activeNotAffectedSQL("?3")+findingOrder,
			scanFinding, EcoGitHubRepo, host, s.nowStr()); err != nil {
			return nil, err
		}
	}
	now := s.now()
	for i := range apps {
		a := &apps[i]
		repo, mapped := eff[a.Name]
		if !p.Enabled || !mapped {
			a.Reasons = append(a.Reasons, "not configured")
			a.Suggestions = sugs[a.Name]
			continue
		}
		a.Repo, a.MappingSource = repo, s.mappingSource(a.Name, confirmed)
		if r, ok := rels[repo]; ok {
			a.Release = &r
		}
		if a.Version == "unknown" {
			a.Reasons = append(a.Reasons, "version unknown")
		}
		src, seen := sources[repo]
		switch {
		case !seen || src.LastOK == "":
			a.Reasons = append(a.Reasons, "advisories not fetched yet")
		default:
			ok, _ := time.Parse(time.RFC3339Nano, src.LastOK)
			if ok.IsZero() || now.Sub(ok) >= staleFactor*p.Interval {
				a.Reasons = append(a.Reasons, "advisories stale, last success "+src.LastOK)
			}
		}
		for _, r := range review {
			if r.Host == a.Host && r.App == a.Name && r.Version == a.Version {
				a.Review = append(a.Review, r)
			}
		}
		if len(a.Review) > 0 {
			a.Reasons = append(a.Reasons, "needs review")
		}
		for _, f := range matched {
			if f.Host == a.Host && f.Pkg == a.Name && f.Installed == a.Version {
				a.Findings = append(a.Findings, f)
			}
		}
		a.Covered = len(a.Reasons) == 0
	}
	return apps, nil
}

// advisoryReview returns the advisories that could not be decided, of one host or (host "") of all hosts.
func (s *Store) advisoryReview(ctx context.Context, host string) ([]ReviewItem, error) {
	return queryAllPtrs(ctx, s.q(), `SELECT host,app,version,ghsa,reason,title,url FROM advisory_review WHERE (?1='' OR host=?1) ORDER BY ghsa`,
		func(x *ReviewItem) []any {
			return []any{&x.Host, &x.App, &x.Version, &x.GHSA, &x.Reason, &x.Title, &x.URL}
		}, host)
}

// coveredApps counts, per host, the applications that are covered by the
// advisory source. Hosts without any are absent.
func (s *Store) coveredApps(ctx context.Context) (map[string]int, error) {
	if !s.advisories.Enabled {
		return nil, nil //nolint:nilnil // advisories are off: a nil map means "no counts", callers range over it
	}
	views, err := s.appViews(ctx, "")
	if err != nil {
		return nil, err
	}
	out := map[string]int{}
	for _, v := range views {
		if v.Covered {
			out[v.Host]++
		}
	}
	return out, nil
}

// hostsJSON encodes host names as a JSON array for `IN (SELECT value FROM json_each(?))`.
func hostsJSON(hs []string) string {
	b, _ := json.Marshal(hs)
	if hs == nil {
		return "[]"
	}
	return string(b)
}
