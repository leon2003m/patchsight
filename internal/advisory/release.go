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

	"patchsight/internal/llm"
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

	maxNotesPerRepo = 30               // releases per repository whose notes are queued for the analysis
	maxAnalyzeRound = 10               // analyses per round (the LLM budget limits it further)
	analyzeRetry    = 15 * time.Minute // a failed analysis is tried again after this time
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
	// Analyzer reads the release notes of the releases between the installed and the latest version. nil = off:
	// the labels then come from the version number only.
	Analyzer llm.NotesAnalyzer
	Log      *slog.Logger
	now      func() time.Time
	paused   time.Time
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

// readReleases returns the newest stable version of repo: the highest version-like tag of the releases that
// are neither drafts nor prereleases, or, if the repository has no usable release, of its tags. source is
// "release" or "tag". It also returns the releases with their notes; the releases list call carries them. Tags have no notes (empty Body).
func readReleases(ctx context.Context, gh ReleaseAPI, repo string) (latest, source string, rels []Release, err error) {
	rels, err = gh.Releases(ctx, repo)
	if err != nil {
		return "", "", nil, err
	}
	tags := make([]string, 0, len(rels))
	for _, r := range rels {
		tags = append(tags, r.Tag)
	}
	if t := highestStable(tags); t != "" {
		return t, "release", rels, nil
	}
	tags, err = gh.Tags(ctx, repo)
	if err != nil {
		return "", "", nil, err
	}
	if t := highestStable(tags); t != "" {
		rels = rels[:0:0]
		for _, t := range tags {
			rels = append(rels, Release{Tag: t})
		}
		return t, "tag", rels, nil
	}
	return "", "", nil, errors.New("no version-like release or tag")
}

// notesToSync picks the releases whose notes are analysed: the stable releases in (oldest installed, latest],
// newest first, at most maxNotesPerRepo. Without a known installed version only the latest release counts.
func notesToSync(rels []Release, latest string, installed []Version) []store.NoteInput {
	b, err := ParseVersion(latest)
	if err != nil {
		return nil
	}
	type pick struct {
		v Version
		r Release
	}
	var picks []pick
	for _, r := range rels {
		v, err := ParseVersion(r.Tag)
		if err != nil || v.pre != nil || v.Compare(b) > 0 {
			continue
		}
		need := len(installed) == 0 && v.Compare(b) == 0
		for _, in := range installed {
			need = need || in.Compare(v) < 0 // some installed version is behind this release
		}
		if need {
			picks = append(picks, pick{v, r})
		}
	}
	sort.SliceStable(picks, func(i, j int) bool { return picks[i].v.Compare(picks[j].v) > 0 })
	if len(picks) > maxNotesPerRepo {
		picks = picks[:maxNotesPerRepo]
	}
	out := make([]store.NoteInput, 0, len(picks))
	for _, p := range picks {
		notes := llm.CleanNotes(p.r.Body)
		out = append(out, store.NoteInput{Version: p.r.Tag, Notes: notes, Truncated: llm.NotesCut(notes)})
	}
	return out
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
	if ctx.Err() == nil { // a new release makes waiting findings fixable again
		if err := u.Store.SyncUpstreamWait(ctx, AtNewestRelease); err != nil {
			u.Log.Error("update check: waiting for upstream", "err", err)
		}
	}
	if u.Analyzer != nil && ctx.Err() == nil {
		u.analyze(ctx)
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
	// The repositories of the confirmed and detected main software are checked the same way (one request each, spread over time).
	if mr, err := u.Store.MainRepos(ctx); err != nil {
		u.Log.Error("update check: read main software repositories", "err", err)
	} else {
		for _, r := range mr {
			if !seen[r] {
				seen[r] = true
				repos = append(repos, r)
			}
		}
	}
	sort.Strings(repos)
	var installed map[string][]Version
	if u.Analyzer != nil {
		var err error
		if installed, err = u.installedByRepo(ctx, eff); err != nil {
			u.Log.Error("update check: read installed versions", "err", err)
		}
	}
	tries, err := u.Store.ReleaseTries(ctx)
	if err != nil {
		u.Log.Error("update check: read state", "err", err)
		return
	}
	checked := 0
	queued, queuedRepos := 0, 0
	defer func() {
		if queued > 0 {
			u.Log.Info("release notes queued", "notes", queued, "repos", queuedRepos)
		}
	}()
	for _, repo := range repos {
		if ctx.Err() != nil || checked >= maxReleaseChecks {
			return
		}
		if t, ok := tries[repo]; ok && u.clock().Sub(t) < u.Interval {
			continue
		}
		checked++
		latest, source, rels, err := readReleases(ctx, u.GitHub, repo)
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
		if u.Analyzer != nil {
			// Queue the notes of every release between the installed versions and the latest. Same notes
			// as before (same hash) are not queued again.
			n, err := u.Store.SyncReleaseNotes(ctx, repo, notesToSync(rels, latest, installed[repo]))
			if err != nil {
				u.Log.Error("save release notes", "repo", repo, "err", err)
			} else if n > 0 {
				queued += n
				queuedRepos++
			}
		}
		if err := u.Store.SaveRelease(ctx, repo, latest, source); err != nil {
			u.Log.Error("save release", "repo", repo, "err", err)
			continue
		}
		u.Log.Info("latest release read", "repo", repo, "latest", latest, "source", source)
	}
}

// installedByRepo lists the installed versions per repository (applications and counted main software).
func (u *Updater) installedByRepo(ctx context.Context, eff map[string]string) (map[string][]Version, error) {
	out := map[string][]Version{}
	insts, err := u.Store.AppInstances(ctx)
	if err != nil {
		return nil, err
	}
	for _, in := range insts {
		if repo, ok := eff[in.Name]; ok {
			if v, err := ParseInstalledVersion(in.Version); err == nil {
				out[repo] = append(out[repo], v)
			}
		}
	}
	mains, err := u.Store.MainSoftwareAll(ctx)
	if err != nil {
		return nil, err
	}
	for _, m := range mains {
		if m.Repo != "" && m.Present && m.Compare != "" {
			if v, err := ParseInstalledVersion(m.Compare); err == nil {
				out[m.Repo] = append(out[m.Repo], v)
			}
		}
	}
	return out, nil
}

// analyze works through the queue of release notes, within the LLM budget. A result is stored once and is
// only replaced when the notes change. The AI output is display data: it triggers nothing.
func (u *Updater) analyze(ctx context.Context) {
	pending, err := u.Store.PendingReleaseNotes(ctx, maxAnalyzeRound, u.clock().Add(-analyzeRetry))
	if err != nil {
		u.Log.Error("release notes: read queue", "err", err)
		return
	}
	analysed, deferred, failed := 0, 0, 0
	defer func() {
		if analysed+deferred+failed > 0 {
			u.Log.Info("release notes analysis", "analysed", analysed, "deferred", deferred, "failed", failed)
		}
	}()
	for i, p := range pending {
		if ctx.Err() != nil {
			return
		}
		res, err := u.Analyzer.Analyze(ctx, p.Notes)
		if errors.Is(err, llm.ErrDeferred) {
			deferred = len(pending) - i // budget or quiet hours: try again next round, not a failure
			return
		}
		if errors.Is(err, llm.ErrOffline) && ctx.Err() == nil {
			// AI offline: not a failure. Every queued release counts as tried, so no notice waits
			// for the analysis; all of them are asked again after analyzeRetry.
			deferred = len(pending) - i
			u.Log.Info("release notes analysis paused, AI offline", "err", err)
			for _, q := range pending[i:] {
				if merr := u.Store.MarkNotesTry(ctx, q.Repo, q.Version, q.Hash, u.clock()); merr != nil {
					u.Log.Error("release notes: save try", "err", merr)
				}
			}
			return
		}
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			failed++
			u.Log.Warn("release notes analysis failed, using the version number", "repo", p.Repo, "version", p.Version, "err", err)
			if merr := u.Store.MarkNotesTry(ctx, p.Repo, p.Version, p.Hash, u.clock()); merr != nil {
				u.Log.Error("release notes: save try", "err", merr)
			}
			continue
		}
		n := store.ReleaseNote{Security: res.Security, Feature: res.Feature, Bugfix: res.Bugfix, Breaking: res.Breaking,
			Summary: res.Summary, Model: u.Analyzer.Model()}
		for _, e := range res.Evidence {
			n.Evidence = append(n.Evidence, store.NoteEvidence{Flag: e.Flag, Quotes: e.Quotes, Unverified: e.Unverified})
		}
		if err := u.Store.SaveNotesAnalysis(ctx, p.Repo, p.Version, p.Hash, n, u.clock()); err != nil {
			u.Log.Error("release notes: save result", "err", err)
			continue
		}
		analysed++
	}
}

type behindHost struct {
	host, version string
	a             Assessment
}

// noticeGroup is one application (or main software repository) and latest version that some hosts are behind
// on. name is the key of the "already announced" state; display is the text of the notice.
type noticeGroup struct {
	name, display, repo, latest string
	main, byVersion             bool
	hosts                       []behindHost
}

// hold reports whether a notice must wait: the analysis of its release notes is queued and was not tried yet.
// A failed analysis does not hold (the notice then uses the version number); the analysis is never a reason to
// stay silent for long.
func (u *Updater) hold(a Assessment) bool { return u.Analyzer != nil && a.Held }

// groups builds the notice groups: the composer applications and the confirmed main software. Only feature and
// security releases (any of the two flags) are kept. A bug-fix release is never announced and sets no state, so it cannot block a
// later feature release.
func (u *Updater) groups(ctx context.Context, eff map[string]string) ([]noticeGroup, error) {
	rels, err := u.Store.Releases(ctx)
	if err != nil {
		return nil, fmt.Errorf("read releases: %w", err)
	}
	insts, err := u.Store.AppInstances(ctx)
	if err != nil {
		return nil, fmt.Errorf("read applications: %w", err)
	}
	fixes, err := u.Store.AppFixVersions(ctx)
	if err != nil {
		return nil, fmt.Errorf("read advisory fixes: %w", err)
	}
	names := make([]string, 0, len(eff))
	for n := range eff {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []noticeGroup
	for _, name := range names {
		rel, ok := rels[eff[name]]
		if !ok {
			continue
		}
		g := noticeGroup{name: name, display: name, repo: eff[name], latest: rel.Latest}
		seenHost := map[string]bool{}
		for _, in := range insts {
			if in.Name != name || seenHost[in.Host] {
				continue
			}
			if a := Assess(in.Version, rel.Latest, fixes[store.AppFixKey(in.Host, in.Name, in.Version)], rel.Notes); a.Update && a.Notable() && !u.hold(a) {
				seenHost[in.Host] = true
				g.hosts = append(g.hosts, behindHost{in.Host, in.Version, a})
			}
		}
		if len(g.hosts) > 0 {
			out = append(out, g)
		}
	}
	mains, err := u.Store.MainSoftwareAll(ctx)
	if err != nil {
		return nil, fmt.Errorf("read main software: %w", err)
	}
	byKey := map[string]*noticeGroup{}
	var keys []string
	for _, m := range mains {
		a, latest, byVersion := MainUpdate(m)
		if m.Auto || !a.Update || !a.Notable() || u.hold(a) {
			continue
		}
		name, display, repo := "main:"+m.Repo, m.Repo, m.Repo
		if m.Repo == "" {
			name, display = "main:pkg:"+m.Ref, m.Ref
		}
		gk := name + "\x00" + latest
		g := byKey[gk]
		if g == nil {
			g = &noticeGroup{name: name, display: display, repo: repo, latest: latest, main: true, byVersion: byVersion}
			byKey[gk] = g
			keys = append(keys, gk)
		}
		dup := false
		for _, h := range g.hosts {
			dup = dup || h.host == m.Host
		}
		if !dup {
			g.hosts = append(g.hosts, behindHost{m.Host, m.Installed, a})
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, *byKey[k])
	}
	return out, nil
}

// announce sends one message per (target, application, new version) for feature
// and security releases. Bug-fix releases are never announced.
func (u *Updater) announce(ctx context.Context, eff map[string]string) {
	groups, err := u.groups(ctx, eff)
	if err != nil {
		u.Log.Error("update check: " + err.Error())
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
	for _, t := range u.Targets {
		sent := 0
		for _, g := range groups {
			if sent >= maxNoticesPerRun || ctx.Err() != nil {
				break
			}
			var hosts []behindHost
			var flags Flags
			sum, onlyVersion, cut := "", true, false
			for _, h := range g.hosts {
				if t.Tenant != "" && tenants[h.host].TenantID != t.Tenant {
					continue // another tenant's host, or unassigned/ambiguous/unknown
				}
				hosts = append(hosts, h)
				flags = flags.or(h.a.Flags)
				onlyVersion = onlyVersion && h.a.ByVersion
				cut = cut || len(h.a.Cut) > 0
				if sum == "" {
					sum = h.a.Summary
				}
			}
			if len(hosts) == 0 {
				continue
			}
			done, err := u.Store.UpdateNotified(ctx, t.Name, g.name, g.latest)
			if err != nil {
				u.Log.Error("update check: read notified state", "err", err)
				return
			}
			if done {
				continue
			}
			if !flags.Security && onlyVersion && !cut {
				// By version number only: a later release of a branch that was already announced
				// (1.3.0 announced, now 1.3.1) brings no new feature. When the release notes were read, the
				// labels are trusted: a feature in 1.3.1 is announced.
				old, err := u.Store.UpdateNotifiedVersions(ctx, t.Name, g.name)
				if err != nil {
					u.Log.Error("update check: read notified state", "err", err)
					return
				}
				if sameBranchAny(old, g.latest) {
					continue
				}
			}
			if err := t.Sender.Send(ctx, u.message(g, flags, sum, onlyVersion, cut, hosts)); err != nil {
				u.Log.Warn("update notice not sent, will retry", "target", t.Name, "err", err)
				continue
			}
			sent++
			if err := u.Store.MarkUpdateNotified(ctx, t.Name, g.name, g.latest, len(hosts)); err != nil {
				u.Log.Error("update check: save notified state", "err", err)
			}
		}
	}
}

func (u *Updater) message(g noticeGroup, flags Flags, summary string, onlyVersion, cut bool, hosts []behindHost) notify.Message {
	name, repo, latest := g.display, g.repo, g.latest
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
		if g.main {
			link = notify.JoinLink(u.PublicURL, "/hosts/"+url.PathEscape(hosts[0].host)+"/software#main-software")
		}
	}
	note := "This is an update notice, not a security finding."
	if flags.Security {
		note = "This release fixes a security problem (advisory data or the release notes). The CVE scanner reports the findings; this notice only labels the release."
	}
	if flags.Breaking {
		note += " The release notes mention a breaking change."
	}
	switch {
	case g.byVersion:
		note += " The labels come from the version number only (no release notes)."
	case onlyVersion:
		note += " The labels come from the version number: the release notes are not analysed yet."
	default:
		note += " The labels come from the release notes, read by the local AI; the UI shows the quotes."
	}
	if cut {
		note += " " + cutNotesText
	}
	src := "Latest release of " + strings.TrimSpace(repo)
	if g.byVersion {
		src = "Newest version of the package manager"
	}
	if summary != "" {
		note += " New: " + notify.SafeText(strings.ReplaceAll(summary, "\n", " / "), 300)
	}
	return notify.Message{
		Title: fmt.Sprintf("%s available: %s %s on %d host(s)", flags.Title(), name, latest, len(hosts)),
		Text: fmt.Sprintf("%s: %s. Installed: %s. %s",
			src, latest, strings.Join(parts, ", "), note),
		Link:     link,
		Severity: notify.SevInfo,
	}
}

// sameBranchAny reports whether one of the versions has the major and minor
// part of latest.
func sameBranchAny(versions []string, latest string) bool {
	l, err := ParseVersion(latest)
	if err != nil {
		return false
	}
	for _, v := range versions {
		if p, err := ParseVersion(v); err == nil && p.sameBranch(l) {
			return true
		}
	}
	return false
}
