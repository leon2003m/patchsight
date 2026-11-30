package advisory

import (
	"context"
	"log/slog"
	"sort"
	"time"

	"patchsight/internal/store"
)

// checkEvery is how often the loop re-matches (database only) and looks for
// repositories that are due. Interval is the time between two fetches of one.
const checkEvery = time.Minute

// Fetcher is what the loop needs from the GitHub client (fakeable in tests).
type Fetcher interface {
	Fetch(ctx context.Context, repo string) ([]store.Advisory, error)
}

// Loop keeps the advisories of the mapped repositories current and the
// matches against the installed applications up to date.
type Loop struct {
	Fetcher Fetcher
	Store   *store.Store
	// Apps are the config entries. The mappings an admin confirmed in the UI are
	// read from the store at every round and added; the config wins on a conflict.
	Apps     []App
	Interval time.Duration // between two fetches of one repository
	Log      *slog.Logger
	now      func() time.Time
}

// Run does one round immediately and then keeps going until ctx is done.
func (l *Loop) Run(ctx context.Context) {
	for {
		l.Once(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(checkEvery):
		}
	}
}

// Once fetches the repositories that are due, one after the other and at most
// once per Interval each, and then re-matches every application. A failed
// fetch (error, rate limit, cap) keeps the last known advisories and is
// retried at the next interval.
func (l *Loop) Once(ctx context.Context) {
	now := time.Now
	if l.now != nil {
		now = l.now
	}
	confirmed, err := l.Store.ConfirmedAppRepos(ctx)
	if err != nil {
		l.Log.Error("read confirmed mappings", "err", err)
		return
	}
	byName := map[string]string{}
	for n, r := range confirmed {
		byName[n] = r
	}
	for _, a := range l.Apps {
		byName[a.Name] = a.Repo
	}
	seen := map[string]bool{}
	var repos []string
	for _, r := range byName {
		if !seen[r] {
			seen[r] = true
			repos = append(repos, r)
		}
	}
	sort.Strings(repos)
	if err := l.Store.PruneAdvisories(ctx, repos); err != nil {
		l.Log.Error("prune advisories", "err", err)
	}
	sources, err := l.Store.AdvisorySources(ctx)
	if err != nil {
		l.Log.Error("read advisory sources", "err", err)
		return
	}
	for _, repo := range repos {
		if ctx.Err() != nil {
			return
		}
		if src, ok := sources[repo]; ok {
			if t, err := time.Parse(time.RFC3339Nano, src.LastTry); err == nil && now().Sub(t) < l.Interval {
				continue
			}
		}
		advs, err := l.Fetcher.Fetch(ctx, repo)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			l.Log.Warn("advisory fetch failed, keeping the last known advisories", "repo", repo, "err", err)
			if ferr := l.Store.SaveAdvisoryFailure(ctx, repo, err.Error()); ferr != nil {
				l.Log.Error("save advisory failure", "repo", repo, "err", ferr)
			}
			continue
		}
		if err := l.Store.SaveAdvisories(ctx, repo, advs); err != nil {
			l.Log.Error("save advisories", "repo", repo, "err", err)
			continue
		}
		l.Log.Info("advisories fetched", "repo", repo, "advisories", len(advs))
	}
	if err := l.match(ctx, byName); err != nil {
		l.Log.Error("match advisories", "err", err)
	}
}

// match recomputes the findings and review items of all applications.
func (l *Loop) match(ctx context.Context, byName map[string]string) error {
	apps, err := l.Store.AppInstances(ctx)
	if err != nil {
		return err
	}
	cache := map[string][]store.Advisory{}
	var fs []store.Finding
	var rs []store.ReviewItem
	for _, app := range apps {
		repo, ok := byName[app.Name]
		if !ok {
			continue
		}
		advs, ok := cache[repo]
		if !ok {
			if advs, err = l.Store.RepoAdvisories(ctx, repo); err != nil {
				return err
			}
			cache[repo] = advs
		}
		f, r := MatchApp(app, advs)
		fs, rs = append(fs, f...), append(rs, r...)
	}
	return l.Store.SaveAdvisoryMatches(ctx, fs, rs)
}
