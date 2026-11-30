package advisory

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"sort"
	"strings"
	"time"

	"patchsight/internal/notify"
	"patchsight/internal/store"
)

// Update notices: for every mapped repository (config or confirmed) PatchSight
// reads the latest release and compares it with the installed versions. A
// notice is NOT a security finding: it is kept apart from findings, coverage
// and review items, and never changes any of them.

const (
	maxReleaseChecks = 10 // repositories per round
	maxNoticesPerRun = 5  // chat lines per target and round
)

// ReleaseAPI is what the release check needs from the GitHub client.
type ReleaseAPI interface {
	Releases(ctx context.Context, repo string) ([]Release, error)
	Tags(ctx context.Context, repo string) ([]string, error)
}

// Sender delivers one chat message (notify.Fanout satisfies it).
type Sender interface {
	Send(ctx context.Context, m notify.Message) error
}

// UpdateTarget is one chat target. Tenant "" is a global (operator) target: it
// hears about every host. A tenant target hears only about the hosts of its own
// tenant (counted and named from those only). A host without a tenant goes to
// the global targets only.
type UpdateTarget struct {
	Name   string // stable key of the "already announced" state
	Sender Sender
	Tenant string
}

// Updater checks the latest releases and announces new versions.
type Updater struct {
	GitHub    ReleaseAPI
	Store     *store.Store
	Targets   []UpdateTarget // none = the UI shows notices, nothing is sent
	PublicURL string
	Interval  time.Duration // between two checks of one repository
	Log       *slog.Logger
	now       func() time.Time
	paused    time.Time
}

// Run does one round immediately and then every checkEvery until ctx is done.
func (u *Updater) Run(ctx context.Context) {
	for {
		u.Once(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(checkEvery):
		}
	}
}

func (u *Updater) clock() time.Time {
	if u.now != nil {
		return u.now()
	}
	return time.Now()
}

// LatestVersion returns the newest stable version of repo: the highest
// version-like tag of the releases that are neither drafts nor prereleases, or,
// if the repository has no usable release, of its tags. source is "release" or "tag".
func LatestVersion(ctx context.Context, gh ReleaseAPI, repo string) (latest, source string, err error) {
	rels, err := gh.Releases(ctx, repo)
	if err != nil {
		return "", "", err
	}
	tags := make([]string, 0, len(rels))
	for _, r := range rels {
		tags = append(tags, r.Tag)
	}
	if t := highestStable(tags); t != "" {
		return t, "release", nil
	}
	tags, err = gh.Tags(ctx, repo)
	if err != nil {
		return "", "", err
	}
	if t := highestStable(tags); t != "" {
		return t, "tag", nil
	}
	return "", "", errors.New("no version-like release or tag")
}

// highestStable picks the highest tag that parses as a version without a
// pre-release part.
func highestStable(tags []string) string {
	best, bestTag := Version{}, ""
	for _, t := range tags {
		v, err := ParseVersion(t)
		if err != nil || v.pre != nil {
			continue
		}
		if bestTag == "" || v.Compare(best) > 0 {
			best, bestTag = v, t
		}
	}
	return bestTag
}

// Behind reports whether installed is older than latest. Anything that cannot
// be compared is not "behind".
func Behind(installed, latest string) bool {
	a, err := ParseVersion(installed)
	if err != nil {
		return false
	}
	b, err := ParseVersion(latest)
	if err != nil {
		return false
	}
	return a.Compare(b) < 0
}

// Once checks the repositories that are due and announces new versions.
func (u *Updater) Once(ctx context.Context) {
	eff, err := u.Store.EffectiveAppRepos(ctx)
	if err != nil {
		u.Log.Error("update check: read mappings", "err", err)
		return
	}
	if u.clock().After(u.paused) {
		u.refresh(ctx, eff)
	}
	if len(u.Targets) > 0 && ctx.Err() == nil {
		u.announce(ctx, eff)
	}
}

func (u *Updater) refresh(ctx context.Context, eff map[string]string) {
	seen := map[string]bool{}
	var repos []string
	for _, r := range eff {
		if !seen[r] {
			seen[r] = true
			repos = append(repos, r)
		}
	}
	sort.Strings(repos)
	tries, err := u.Store.ReleaseTries(ctx)
	if err != nil {
		u.Log.Error("update check: read state", "err", err)
		return
	}
	checked := 0
	for _, repo := range repos {
		if ctx.Err() != nil || checked >= maxReleaseChecks {
			return
		}
		if t, ok := tries[repo]; ok && u.clock().Sub(t) < u.Interval {
			continue
		}
		checked++
		latest, source, err := LatestVersion(ctx, u.GitHub, repo)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if errors.Is(err, ErrRateLimited) {
				u.Log.Warn("update check paused: GitHub rate limit", "pause", rateLimitPause)
				u.paused = u.clock().Add(rateLimitPause)
				return
			}
			u.Log.Warn("release check failed, keeping the last known release", "repo", repo, "err", err)
			if ferr := u.Store.SaveReleaseFailure(ctx, repo, err.Error()); ferr != nil {
				u.Log.Error("save release failure", "repo", repo, "err", ferr)
			}
			continue
		}
		if err := u.Store.SaveRelease(ctx, repo, latest, source); err != nil {
			u.Log.Error("save release", "repo", repo, "err", err)
			continue
		}
		u.Log.Info("latest release read", "repo", repo, "latest", latest, "source", source)
	}
}

type behindHost struct{ host, version string }

// announce sends one message per (target, application, new version).
func (u *Updater) announce(ctx context.Context, eff map[string]string) {
	rels, err := u.Store.Releases(ctx)
	if err != nil {
		u.Log.Error("update check: read releases", "err", err)
		return
	}
	insts, err := u.Store.AppInstances(ctx)
	if err != nil {
		u.Log.Error("update check: read applications", "err", err)
		return
	}
	var tenants map[string]store.HostTenant
	for _, t := range u.Targets {
		if t.Tenant != "" {
			if tenants, err = u.Store.HostTenants(ctx); err != nil {
				u.Log.Error("update check: read host tenants", "err", err) // fail closed: no tenant message
				return
			}
			break
		}
	}
	names := make([]string, 0, len(eff))
	for n := range eff {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, t := range u.Targets {
		sent := 0
		for _, name := range names {
			rel, ok := rels[eff[name]]
			if !ok || sent >= maxNoticesPerRun || ctx.Err() != nil {
				continue
			}
			var hosts []behindHost
			seenHost := map[string]bool{}
			for _, in := range insts {
				if in.Name != name || !Behind(in.Version, rel.Latest) {
					continue
				}
				if t.Tenant != "" && tenants[in.Host].TenantID != t.Tenant {
					continue // another tenant's host, or unassigned/ambiguous/unknown
				}
				if !seenHost[in.Host] {
					seenHost[in.Host] = true
					hosts = append(hosts, behindHost{in.Host, in.Version})
				}
			}
			if len(hosts) == 0 {
				continue
			}
			done, err := u.Store.UpdateNotified(ctx, t.Name, name, rel.Latest)
			if err != nil {
				u.Log.Error("update check: read notified state", "err", err)
				return
			}
			if done {
				continue
			}
			if err := t.Sender.Send(ctx, u.message(name, eff[name], rel.Latest, hosts)); err != nil {
				u.Log.Warn("update notice not sent, will retry", "target", t.Name, "err", err)
				continue
			}
			sent++
			if err := u.Store.MarkUpdateNotified(ctx, t.Name, name, rel.Latest, len(hosts)); err != nil {
				u.Log.Error("update check: save notified state", "err", err)
			}
		}
	}
}

func (u *Updater) message(name, repo, latest string, hosts []behindHost) notify.Message {
	counts := map[string]int{}
	for _, h := range hosts {
		counts[h.version]++
	}
	vers := make([]string, 0, len(counts))
	for v := range counts {
		vers = append(vers, v)
	}
	sort.Strings(vers)
	var parts []string
	for i, v := range vers {
		if i >= 5 {
			parts = append(parts, fmt.Sprintf("and %d more version(s)", len(vers)-i))
			break
		}
		parts = append(parts, fmt.Sprintf("%s (%d)", notify.SafeText(v, 40), counts[v]))
	}
	link := notify.JoinLink(u.PublicURL, "/hosts")
	if len(hosts) == 1 {
		link = notify.JoinLink(u.PublicURL, "/hosts/"+url.PathEscape(hosts[0].host)+"/software?origin=php")
	}
	return notify.Message{
		Title: fmt.Sprintf("Update available: %s %s on %d host(s)", name, latest, len(hosts)),
		Text: fmt.Sprintf("Latest release of %s: %s. Installed: %s. This is an update notice, not a security finding.",
			strings.TrimSpace(repo), latest, strings.Join(parts, ", ")),
		Link:     link,
		Severity: notify.SevInfo,
	}
}
