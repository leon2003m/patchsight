// Package playbook checks, read-only, whether the reviewed Semaphore templates
// in the config exist in the Semaphore project and run the configured
// playbook, and says which fix could be rolled out through which template
// (docs/PLAYBOOK-CHECK.md). It starts nothing and never writes a playbook.
package playbook

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"patchsight/internal/semaphore"
)

// The kinds of fix a template can be declared for.
const (
	FixOSUpdate      = "os_update"
	FixStackUpdate   = "stack_update"
	FixDisableSvc    = "disable_service"
	FixIPLimit       = "ip_limit"
	FixReboot        = "reboot"
	FixPackageRemove = "package_remove"
	DefaultInterval  = 10 * time.Minute
	maxErrLen        = 200
	semaphoreTimeout = 30 * time.Second
)

// ValidFixes reports whether s is one of the fix kinds.
func ValidFixes(s string) bool {
	switch s {
	case FixOSUpdate, FixStackUpdate, FixDisableSvc, FixIPLimit, FixReboot, FixPackageRemove:
		return true
	}
	return false
}

// MitigationFixes are the kinds offered for a finding without a fixed version.
var MitigationFixes = []string{FixDisableSvc, FixIPLimit}

// Entry is one configured template of the catalog.
type Entry struct {
	Name       string // config name, e.g. "os_update"
	Fixes      string // one of the Fix* kinds
	TemplateID int    // id in the Semaphore project
	Playbook   string // the playbook path the template must run
}

// Verdict is the check result of one entry.
type Verdict string

// The verdicts of one entry.
const (
	OK         Verdict = "ok"
	Missing    Verdict = "missing"
	Mismatch   Verdict = "mismatch"
	NotChecked Verdict = "not_checked"
)

// Result is one entry with its verdict.
type Result struct {
	Entry
	Verdict Verdict
	// Actual is the playbook the template really runs (Mismatch only).
	Actual string
}

// Snapshot is the state of the last checks.
type Snapshot struct {
	// Attempted: a check was tried at least once.
	Attempted bool
	// LastOK is the time of the last successful read of the template list
	// (zero = never).
	LastOK time.Time
	// LastAttempt is the time of the last try.
	LastAttempt time.Time
	// Err is the fixed-text reason the last try failed ("" = it succeeded).
	Err string
	// Repo: the verdicts come from the playbook files of the Git repository, not
	// from Semaphore.
	Repo    bool
	Results []Result // sorted by name; all NotChecked when Err != ""
}

// Problems counts the results that are not ok.
func (s Snapshot) Problems() int {
	n := 0
	for _, r := range s.Results {
		if r.Verdict != OK {
			n++
		}
	}
	return n
}

// Lister reads the Semaphore project's templates (*semaphore.Client).
type Lister interface {
	ListTemplates(ctx context.Context) ([]semaphore.RemoteTemplate, error)
}

// RepoLister lists the playbook files of the read-only Git repository from
// memory (*playbookrepo.Checker). ok is false when the repository has not been
// read successfully yet; errText then says why. It never does I/O.
type RepoLister interface {
	PlaybookPaths() (paths []string, ok bool, errText string)
}

// Checker holds the catalog and the in-memory result of the last check. The
// zero value is not usable; use New. It is safe for concurrent use.
type Checker struct {
	entries []Entry
	lister  Lister     // nil = no token: every verdict is "not checked"
	repo    RepoLister // used only when lister is nil: the playbook files stand in for the Semaphore template list
	baseURL string     // Semaphore url without trailing slash ("" = no links)
	project int
	log     *slog.Logger
	now     func() time.Time

	mu   sync.RWMutex
	snap Snapshot
}

// Options configures New.
type Options struct {
	Entries []Entry
	Lister  Lister // nil when no status token is configured
	// Repo (optional) is used only when Lister is nil: an entry is "ok" when its
	// playbook file is in the Git repository, "missing" when it is not. No
	// Semaphore connection is needed.
	Repo      RepoLister
	BaseURL   string
	ProjectID int
	Log       *slog.Logger     // nil = slog.Default()
	Now       func() time.Time // nil = time.Now
}

// New returns a Checker. Before the first check every verdict is "not checked".
func New(o Options) *Checker {
	c := &Checker{entries: append([]Entry(nil), o.Entries...), lister: o.Lister, repo: o.Repo,
		baseURL: strings.TrimRight(o.BaseURL, "/"), project: o.ProjectID, log: o.Log, now: o.Now}
	if c.log == nil {
		c.log = slog.Default()
	}
	if c.now == nil {
		c.now = time.Now
	}
	sort.Slice(c.entries, func(i, j int) bool { return c.entries[i].Name < c.entries[j].Name })
	c.snap = Snapshot{Results: c.unchecked()}
	return c
}

func (c *Checker) unchecked() []Result {
	rs := make([]Result, 0, len(c.entries))
	for _, e := range c.entries {
		rs = append(rs, Result{Entry: e, Verdict: NotChecked})
	}
	return rs
}

// Run checks once and then every interval until ctx ends.
func (c *Checker) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = DefaultInterval
	}
	if c.RepoMode() && interval > time.Minute {
		interval = time.Minute // memory only, and the repository read may land after the first check
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		c.CheckOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// CheckOnce reads the template list and stores the verdicts. A failure keeps
// the time of the last success and turns every verdict into "not checked".
func (c *Checker) CheckOnce(ctx context.Context) {
	now := c.now()
	if len(c.entries) == 0 {
		c.mu.Lock()
		c.snap = Snapshot{Attempted: true, LastOK: now, LastAttempt: now}
		c.mu.Unlock()
		return
	}
	res, errText := c.evaluate(ctx)
	c.mu.Lock()
	prev := c.snap
	next := Snapshot{Attempted: true, LastOK: prev.LastOK, LastAttempt: now, Err: errText, Repo: c.RepoMode()}
	if errText == "" {
		next.LastOK, next.Results = now, res
	} else {
		next.Results = c.unchecked()
	}
	c.snap = next
	c.mu.Unlock()
	c.logChanges(prev, next)
}

func (c *Checker) evaluate(ctx context.Context) ([]Result, string) {
	if c.lister == nil && c.repo != nil {
		return c.evaluateRepo()
	}
	if c.lister == nil {
		return nil, "no status token configured and no playbook repository configured"
	}
	ctx, cancel := context.WithTimeout(ctx, semaphoreTimeout)
	defer cancel()
	remote, err := c.lister.ListTemplates(ctx)
	if err != nil {
		return nil, cleanErr(err)
	}
	byID := make(map[int]semaphore.RemoteTemplate, len(remote))
	for _, r := range remote {
		byID[r.ID] = r
	}
	out := make([]Result, 0, len(c.entries))
	for _, e := range c.entries {
		r := Result{Entry: e}
		rt, found := byID[e.TemplateID]
		switch {
		case !found:
			r.Verdict = Missing
		case rt.Bad:
			return nil, fmt.Sprintf("template %d has unacceptable name or playbook values", e.TemplateID)
		case rt.Playbook == e.Playbook:
			r.Verdict = OK
		default:
			r.Verdict, r.Actual = Mismatch, rt.Playbook
		}
		out = append(out, r)
	}
	return out, ""
}

// evaluateRepo checks the catalog against the playbook files of the Git
// repository. A repository that was not read gives "not checked", never "ok".
func (c *Checker) evaluateRepo() ([]Result, string) {
	paths, ok, why := c.repo.PlaybookPaths()
	if !ok {
		if why == "" {
			why = "the playbook repository has not been read yet"
		}
		return nil, why
	}
	out := make([]Result, 0, len(c.entries))
	for _, e := range c.entries {
		r := Result{Entry: e, Verdict: Missing}
		for _, p := range paths {
			if SamePlaybook(e.Playbook, p) {
				r.Verdict = OK
				break
			}
		}
		out = append(out, r)
	}
	return out, ""
}

// SamePlaybook compares the playbook field of a template with a repository
// path: equal, or one is the tail of the other at a "/" boundary.
func SamePlaybook(tpl, repoPath string) bool {
	tpl = strings.TrimPrefix(tpl, "./")
	return tpl != "" && (tpl == repoPath || strings.HasSuffix(repoPath, "/"+tpl) || strings.HasSuffix(tpl, "/"+repoPath))
}

// RepoMode reports whether the check reads the Git repository instead of Semaphore.
func (c *Checker) RepoMode() bool { return c.lister == nil && c.repo != nil }

func (c *Checker) logChanges(prev, next Snapshot) {
	if next.Err != "" && prev.Err != next.Err {
		c.log.Warn("playbook check: not checked", "err", next.Err)
	}
	if next.Err != "" {
		return
	}
	old := map[string]Verdict{}
	for _, r := range prev.Results {
		old[r.Name] = r.Verdict
	}
	for _, r := range next.Results {
		if old[r.Name] == r.Verdict {
			continue
		}
		lvl := slog.LevelInfo
		if r.Verdict != OK {
			lvl = slog.LevelWarn
		}
		c.log.Log(context.Background(), lvl, "playbook check", "template", r.Name, "template_id", r.TemplateID,
			"verdict", string(r.Verdict), "actual_playbook", r.Actual)
	}
}

func cleanErr(err error) string {
	s := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, err.Error())
	if len(s) > maxErrLen {
		s = s[:maxErrLen]
	}
	return s
}

// Snapshot returns a copy of the current state.
func (c *Checker) Snapshot() Snapshot {
	c.mu.RLock()
	defer c.mu.RUnlock()
	s := c.snap
	s.Results = append([]Result(nil), s.Results...)
	return s
}

// Link is the Semaphore page of an entry's template, built only from the
// configured url, the project id and the numeric template id ("" = no url).
func (c *Checker) Link(e Entry) string {
	if c.baseURL == "" || c.project <= 0 || e.TemplateID <= 0 {
		return ""
	}
	return fmt.Sprintf("%s/project/%d/templates/%d", c.baseURL, c.project, e.TemplateID)
}

// Kind is the overall answer of Advise.
type Kind string

// The answers of Advise.
const (
	// Fits: at least one template of the wanted kind checked ok.
	Fits Kind = "fits"
	// None: no template of the wanted kind is configured.
	None Kind = "none"
	// Unchecked: templates are configured, but the check has not succeeded
	// (unknown, never shown as fitting).
	Unchecked Kind = "unchecked"
	// MissingTpl: templates are configured, all of them are missing in Semaphore.
	MissingTpl Kind = "missing"
	// MismatchTpl: no template fits and at least one runs another playbook.
	MismatchTpl Kind = "mismatch"
)

// Advice is the answer for one need ("which template could roll this out").
type Advice struct {
	Kind Kind
	// Results are the candidates: the ok ones for Fits, else every candidate.
	Results []Result
	Snap    Snapshot
	// Links maps entry name to its Semaphore link ("" = none).
	Links map[string]string
}

// Advise matches a need to the catalog: the entries whose Fixes is one of
// fixes. Only a result that checked ok fits; anything else never does.
func (c *Checker) Advise(fixes ...string) Advice {
	snap := c.Snapshot()
	want := map[string]bool{}
	for _, f := range fixes {
		want[f] = true
	}
	a := Advice{Snap: snap, Links: map[string]string{}}
	var oks, all []Result
	for _, r := range snap.Results {
		if !want[r.Fixes] {
			continue
		}
		all = append(all, r)
		if r.Verdict == OK {
			oks = append(oks, r)
		}
		a.Links[r.Name] = c.Link(r.Entry)
	}
	switch {
	case len(all) == 0:
		a.Kind = None
	case len(oks) > 0:
		a.Kind, a.Results = Fits, oks
	default:
		a.Results = all
		a.Kind = MissingTpl
		for _, r := range all {
			switch r.Verdict {
			case NotChecked:
				a.Kind = Unchecked
			case Mismatch:
				if a.Kind != Unchecked {
					a.Kind = MismatchTpl
				}
			default:
				// OK and Missing do not change the kind
			}
		}
	}
	return a
}

// Health is the summary of the status API: checked_at is the last successful
// check (zero = never), OK is true when every catalog entry checked ok (also
// when the catalog is empty), Problems counts the entries that are not ok.
type Health struct {
	CheckedAt time.Time
	OK        bool
	Problems  int
}

// Health summarises the current state.
func (c *Checker) Health() Health {
	s := c.Snapshot()
	p := s.Problems()
	return Health{CheckedAt: s.LastOK, OK: p == 0, Problems: p}
}
