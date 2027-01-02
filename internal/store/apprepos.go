package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Sources of a repository suggestion.
const (
	SuggestPackagist = "packagist"
	SuggestDirect    = "direct"
	SuggestSearch    = "search"
	SuggestAI        = "ai"
)

// Tag states of a verified suggestion.
const (
	TagFound   = "found"   // a tag equal to the installed version exists
	TagMissing = "missing" // the version is known, no tag matches: flagged
	TagUnknown = "unknown" // the version is unknown, so no tag was looked for
)

// Mapping sources as the views show them.
const (
	MapConfig    = "config"
	MapConfirmed = "confirmed"
)

// ErrNoSuggestion is returned when a confirm or reject names a suggestion that
// does not exist (any more) for an application visible to the caller.
var ErrNoSuggestion = errors.New("no such suggestion")

// RepoSuggestion is a VERIFIED candidate repository for a composer
// application. It counts for nothing until an admin confirms it. All text is
// validated before it is stored (repo names, versions, fixed vocabularies).
type RepoSuggestion struct {
	Name, Repo, Source string
	Archived           bool
	TagState           string // TagFound | TagMissing | TagUnknown
	Version            string // the installed version it was checked for
	Ref                string // tag or branch whose composer.json carried the name
	CheckedAt          string
	State              string // pending
}

// AppRelease is the latest release of a mapped repository.
type AppRelease struct {
	Repo, Latest string
	Source       string // "release" | "tag"
	LastOK       string
	// Notes is the analysis state of the releases of the repository (release notes read by the local AI).
	Notes []ReleaseNote
}

// DetectApp is one installed version of a detected application that has no
// mapping, with the time detection last ran for its name.
type DetectApp struct {
	Name, Version string
	CheckedAt     string // "" = never
}

// ConfirmedAppRepos returns the admin-confirmed mappings, by composer name.
func (s *Store) ConfirmedAppRepos(ctx context.Context) (map[string]string, error) {
	rows, err := queryAll(ctx, s.db, `SELECT name,repo FROM app_repo_mappings`,
		func(r *sql.Rows, x *[2]string) error { return r.Scan(&x[0], &x[1]) })
	out := make(map[string]string, len(rows))
	for _, r := range rows {
		out[r[0]] = r[1]
	}
	return out, err
}

// EffectiveAppRepos is the mapping the matcher, the coverage logic and the
// release check use: the config entries plus the confirmed ones, the config
// winning on a conflict. Empty when the advisory source is off.
func (s *Store) EffectiveAppRepos(ctx context.Context) (map[string]string, error) {
	if !s.advisories.Enabled {
		return map[string]string{}, nil
	}
	conf, err := s.ConfirmedAppRepos(ctx)
	if err != nil {
		return nil, err
	}
	return mergeMappings(s.advisories.Apps, conf), nil
}

func mergeMappings(cfg, confirmed map[string]string) map[string]string {
	out := make(map[string]string, len(cfg)+len(confirmed))
	for n, r := range confirmed {
		out[n] = r
	}
	for n, r := range cfg {
		out[n] = r
	}
	return out
}

// mappingSource says where the mapping of name comes from ("" = none).
func (s *Store) mappingSource(name string, confirmed map[string]string) string {
	if _, ok := s.advisories.Apps[name]; ok {
		return MapConfig
	}
	if _, ok := confirmed[name]; ok {
		return MapConfirmed
	}
	return ""
}

// DetectApps lists the installed versions of the composer applications that
// have no mapping (config or confirmed), least recently checked names first.
func (s *Store) DetectApps(ctx context.Context) ([]DetectApp, error) {
	eff, err := s.EffectiveAppRepos(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := queryAll(ctx, s.db, `SELECT DISTINCT l.name, l.version, COALESCE(c.checked_at,'') FROM lang_packages l
LEFT JOIN app_repo_checks c ON c.name=l.name
WHERE `+appRowAs("l")+` AND l.host IN (SELECT name FROM hosts WHERE lang_state='ok') ORDER BY COALESCE(c.checked_at,''), l.name, l.version`,
		func(r *sql.Rows, a *DetectApp) error { return r.Scan(&a.Name, &a.Version, &a.CheckedAt) })
	if err != nil {
		return nil, err
	}
	var out []DetectApp
	for _, a := range rows {
		if _, mapped := eff[a.Name]; !mapped {
			out = append(out, a)
		}
	}
	return out, nil
}

func appRowAs(alias string) string {
	return alias + `.ecosystem='composer' AND ` + alias + `.path LIKE '%/vendor/composer/installed.php'`
}

// RejectedRepos returns the repositories an admin rejected, as "name repo" keys.
func (s *Store) RejectedRepos(ctx context.Context) (map[string]bool, error) {
	rows, err := queryAll(ctx, s.db, `SELECT name,repo FROM app_repo_suggestions WHERE state='rejected'`,
		func(r *sql.Rows, x *[2]string) error { return r.Scan(&x[0], &x[1]) })
	out := map[string]bool{}
	for _, r := range rows {
		out[r[0]+" "+r[1]] = true
	}
	return out, err
}

// SaveSuggestions replaces the pending suggestions of name with the verified
// candidates found now and records the check. Rejected and confirmed rows stay.
func (s *Store) SaveSuggestions(ctx context.Context, name string, sugs []RepoSuggestion, unverified int, note string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM app_repo_suggestions WHERE name=? AND state='pending'`, name); err != nil {
		return err
	}
	now := s.ts()
	for _, g := range sugs {
		arch := 0
		if g.Archived {
			arch = 1
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO app_repo_suggestions(name,repo,source,archived,tag_state,version,ref,state,checked_at) VALUES (?,?,?,?,?,?,?,'pending',?)`,
			name, g.Repo, g.Source, arch, g.TagState, g.Version, g.Ref, now); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO app_repo_checks(name,checked_at,unverified,note) VALUES (?,?,?,?)
		 ON CONFLICT(name) DO UPDATE SET checked_at=excluded.checked_at, unverified=excluded.unverified, note=excluded.note`,
		name, now, unverified, note); err != nil {
		return err
	}
	return tx.Commit()
}

// AppRepoCheck is the diagnostics of the last detection run for a name.
type AppRepoCheck struct {
	Name, CheckedAt, Note string
	Unverified            int
}

// AppRepoChecks returns the detection diagnostics (counts of unverified
// candidates, never the candidates themselves).
func (s *Store) AppRepoChecks(ctx context.Context) ([]AppRepoCheck, error) {
	return queryAll(ctx, s.db, `SELECT name,checked_at,unverified,note FROM app_repo_checks ORDER BY name`,
		func(r *sql.Rows, c *AppRepoCheck) error { return r.Scan(&c.Name, &c.CheckedAt, &c.Unverified, &c.Note) })
}

// pendingSuggestions returns the pending suggestions, by composer name.
func (s *Store) pendingSuggestions(ctx context.Context) (map[string][]RepoSuggestion, error) {
	rows, err := queryAll(ctx, s.db, `SELECT name,repo,source,archived,tag_state,version,ref,state,checked_at FROM app_repo_suggestions WHERE state='pending' ORDER BY name,
 CASE source WHEN 'packagist' THEN 0 WHEN 'direct' THEN 1 WHEN 'search' THEN 2 ELSE 3 END, repo`,
		func(r *sql.Rows, g *RepoSuggestion) error {
			var arch int
			if err := r.Scan(&g.Name, &g.Repo, &g.Source, &arch, &g.TagState, &g.Version, &g.Ref, &g.State, &g.CheckedAt); err != nil {
				return err
			}
			g.Archived = arch != 0
			return nil
		})
	out := map[string][]RepoSuggestion{}
	for _, g := range rows {
		out[g.Name] = append(out[g.Name], g)
	}
	return out, err
}

// appVisibleOnHost reports whether host is in sc and runs the application name.
func appVisibleOnHost(ctx context.Context, tx *sql.Tx, sc Scope, host, name string) (bool, error) {
	var n int
	err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM lang_packages WHERE `+appRow+` AND host=?1 AND name=?2 AND `+hostScopeSQL("host", "?3"),
		host, name, sc.json()).Scan(&n)
	return n > 0, err
}

// MaxMappings bounds config plus confirmed mappings (one request per
// repository and interval).
const MaxMappings = 100

// ConfirmAppRepo turns a pending suggestion into a mapping, as the admin who
// saw it on host. The host must be in sc and run the application. Mappings are
// global (keyed by composer name), so the caller decides who may call this.
func (s *Store) ConfirmAppRepo(ctx context.Context, sc Scope, actor, host, name, repo string) error {
	return s.decideSuggestion(ctx, sc, actor, host, name, repo, "confirm")
}

// RejectAppRepo marks a pending suggestion as rejected: it is not suggested again.
func (s *Store) RejectAppRepo(ctx context.Context, sc Scope, actor, host, name, repo string) error {
	return s.decideSuggestion(ctx, sc, actor, host, name, repo, "reject")
}

// UnconfirmAppRepo removes a confirmed mapping (never a config one) and marks
// the repository as rejected for that application.
func (s *Store) UnconfirmAppRepo(ctx context.Context, sc Scope, actor, host, name string) error {
	return s.decideSuggestion(ctx, sc, actor, host, name, "", "unconfirm")
}

func (s *Store) decideSuggestion(ctx context.Context, sc Scope, actor, host, name, repo, action string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	ok, err := appVisibleOnHost(ctx, tx, sc, host, name)
	if err != nil {
		return err
	}
	if !ok {
		return ErrHostNotVisible
	}
	if _, cfg := s.advisories.Apps[name]; cfg {
		return fmt.Errorf("%w: %s is mapped in the config", ErrInvalid, name)
	}
	now := s.ts()
	switch action {
	case "confirm":
		var state string
		err := tx.QueryRowContext(ctx, `SELECT state FROM app_repo_suggestions WHERE name=? AND repo=?`, name, repo).Scan(&state)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && state != "pending") {
			return ErrNoSuggestion
		}
		if err != nil {
			return err
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_repo_mappings WHERE name<>?`, name).Scan(&n); err != nil {
			return err
		}
		if n+len(s.advisories.Apps) >= MaxMappings {
			return fmt.Errorf("%w: too many mappings", ErrInvalid)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_repo_mappings(name,repo,confirmed_by,confirmed_at) VALUES (?,?,?,?)
ON CONFLICT(name) DO UPDATE SET repo=excluded.repo, confirmed_by=excluded.confirmed_by, confirmed_at=excluded.confirmed_at`, name, repo, actor, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE app_repo_suggestions SET state=CASE WHEN repo=? THEN 'confirmed' ELSE 'superseded' END WHERE name=? AND state IN ('pending','confirmed')`, repo, name); err != nil {
			return err
		}
	case "reject":
		res, err := tx.ExecContext(ctx, `UPDATE app_repo_suggestions SET state='rejected' WHERE name=? AND repo=? AND state='pending'`, name, repo)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNoSuggestion
		}
	case "unconfirm":
		if err := tx.QueryRowContext(ctx, `SELECT repo FROM app_repo_mappings WHERE name=?`, name).Scan(&repo); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNoSuggestion
			}
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM app_repo_mappings WHERE name=?`, name); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE app_repo_suggestions SET state='rejected' WHERE name=? AND repo=?`, name, repo); err != nil {
			return err
		}
	default:
		return fmt.Errorf("%w: unknown action", ErrInvalid)
	}
	if err := s.appendAuditTx(ctx, tx, actor, "app_repo_"+action, host, "app="+name+" repo="+repo); err != nil {
		return err
	}
	return tx.Commit()
}

// SaveRelease records the result of a release check for repo.
func (s *Store) SaveRelease(ctx context.Context, repo, latest, source string) error {
	now := s.ts()
	_, err := s.db.ExecContext(ctx, `INSERT INTO app_release_state(repo,latest,source,last_try,last_ok,error) VALUES (?,?,?,?,?,'')
ON CONFLICT(repo) DO UPDATE SET latest=excluded.latest, source=excluded.source, last_try=excluded.last_try, last_ok=excluded.last_ok, error=''`,
		repo, latest, source, now, now)
	return err
}

// SaveReleaseFailure records a failed check; the last known release stays.
func (s *Store) SaveReleaseFailure(ctx context.Context, repo, msg string) error {
	if len(msg) > 300 {
		msg = msg[:300]
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO app_release_state(repo,last_try,error) VALUES (?,?,?)
ON CONFLICT(repo) DO UPDATE SET last_try=excluded.last_try, error=excluded.error`, repo, s.ts(), msg)
	return err
}

// SaveReleaseIncomplete records a check that could not read the whole release or tag list. The last known
// release stays for display but loses its check time: it may come from a partial list, so nothing counts as
// being at the newest release on its word.
func (s *Store) SaveReleaseIncomplete(ctx context.Context, repo, msg string) error {
	if err := s.SaveReleaseFailure(ctx, repo, msg); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `UPDATE app_release_state SET last_ok='' WHERE repo=?`, repo)
	return err
}

// ReleaseTries returns the time of the last attempt per repository.
func (s *Store) ReleaseTries(ctx context.Context) (map[string]time.Time, error) {
	rows, err := queryAll(ctx, s.db, `SELECT repo,last_try FROM app_release_state`,
		func(r *sql.Rows, x *[2]string) error { return r.Scan(&x[0], &x[1]) })
	out := map[string]time.Time{}
	for _, r := range rows {
		if t, e := time.Parse(time.RFC3339Nano, r[1]); e == nil {
			out[r[0]] = t
		}
	}
	return out, err
}

// Releases returns the known latest release per repository (only repositories
// that have one).
func (s *Store) Releases(ctx context.Context) (map[string]AppRelease, error) {
	rows, err := queryAll(ctx, s.db, `SELECT repo,latest,source,last_ok FROM app_release_state WHERE latest<>''`,
		func(r *sql.Rows, a *AppRelease) error { return r.Scan(&a.Repo, &a.Latest, &a.Source, &a.LastOK) })
	if err != nil {
		return nil, err
	}
	notes, err := s.ReleaseNotes(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]AppRelease, len(rows))
	for _, a := range rows {
		a.Notes = notes[a.Repo]
		out[a.Repo] = a
	}
	return out, nil
}

// UpdateNotified reports whether (target, name, version) was already announced.
func (s *Store) UpdateNotified(ctx context.Context, target, name, version string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_update_notified WHERE target=? AND name=? AND version=?`, target, name, version).Scan(&n)
	return n > 0, err
}

// UpdateNotifiedVersions lists the versions of an application that were
// announced to a target.
func (s *Store) UpdateNotifiedVersions(ctx context.Context, target, name string) ([]string, error) {
	return queryAll(ctx, s.db, `SELECT version FROM app_update_notified WHERE target=? AND name=?`,
		func(r *sql.Rows, v *string) error { return r.Scan(v) }, target, name)
}

// MarkUpdateNotified records an announced update notice.
func (s *Store) MarkUpdateNotified(ctx context.Context, target, name, version string, hosts int) error {
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO app_update_notified(target,name,version,hosts,notified_at) VALUES (?,?,?,?,?)`,
		target, name, version, hosts, s.ts())
	return err
}
