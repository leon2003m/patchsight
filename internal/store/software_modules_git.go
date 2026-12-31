package store

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"patchsight/internal/inventory"
)

// Git checkouts as software modules (docs/SOFTWARE-MODULES.md). A checkout whose origin is a GitHub repository and that has a tag
// (git describe) or a commit date is a software module: identity = the origin repository (owner/name), version = the tag, or the
// date of the HEAD commit when no tag is reachable. The checkout is the evidence; nothing is entered by hand.
//
// Only a repository whose origin is https://github.com/<owner>/<repo> without user or password is asked about at
// api.github.com (inventory.GitCheckout.PublicGitHub): the name of another checkout can be private. A checkout list that is
// too old (ExpireGitCheckouts, seen_at = "") is not covered and explains no path; it stays listed and stays a gap.
//
// Coverage comes from the GitHub security advisories of that repository, and only from them: the repository is the identity, so no
// mapping has to be confirmed. It is covered when the advisory source is on, the repository was fetched lately, the version is a tag
// that the checkout sits exactly on, and no advisory is left undecided (a version scheme that cannot be compared, such as a month
// tag, leaves the advisories in review). Everything else is "detected, not covered" with the reason.

// ModSourceGit is the source of a module that is a git checkout.
const ModSourceGit = "git-checkout"

// gitModuleRepo returns the "owner/name" of the GitHub origin of a checkout that is a software module, else "".
func gitModuleRepo(c inventory.GitCheckout) string {
	repo := inventory.GitHubRepoFromURL(inventory.StripURLCredentials(c.Remote))
	if repo == "" || (c.Describe == "" && c.CommitDate == "") {
		return ""
	}
	return repo
}

// gitModuleVersion returns the version of a checkout module: the tag, or the commit date. tagged is true for a tag; ahead is the
// number of commits after the tag (0 = HEAD is the tag, -1 = after the tag by a number that could not be read).
func gitModuleVersion(describe, commitDate string) (version string, tagged bool, ahead int) {
	if describe == "" {
		return commitDate, false, 0
	}
	tag, isAhead := inventory.GitTagVersion(describe)
	if isAhead {
		// "<tag>-<n>-g<hash>": the number of commits is the second last part
		rest := strings.TrimPrefix(describe, tag+"-")
		n, _, _ := strings.Cut(rest, "-")
		var err error
		if ahead, err = strconv.Atoi(n); err != nil || ahead <= 0 {
			ahead = -1 // after the tag, by an unknown number: never "exactly the release"
		}
	}
	return tag, true, ahead
}

type gitRow struct {
	host, path, repo, describe, date, head string
	public, current                        bool // the repository may be named to GitHub; the list is not expired
}

func gitRowPtrs(g *gitRow) []any {
	return []any{&g.host, &g.path, &g.repo, &g.describe, &g.date, &g.head, &g.public, &g.current}
}

const gitRowCols = `g.host, g.path, g.module_repo, g.describe, g.commit_date, g.head, g.public_remote, g.seen_at<>''`

// GitModuleInstances lists the git checkout modules of the hosts whose language inventory is current, as applications for the
// advisory matcher: Name is the repository ("owner/name"), Version the tag. Only a checkout that sits exactly on a tag is
// matched; a checkout after a tag, or without a tag, has no version that an advisory range can be compared with.
func (s *Store) GitModuleInstances(ctx context.Context) ([]AppInstance, error) {
	rows, err := queryAllPtrs(ctx, s.q(), `SELECT `+gitRowCols+` FROM git_checkouts g
JOIN hosts h ON h.name=g.host AND h.lang_state='ok' WHERE g.module_repo<>'' ORDER BY g.host, g.path`, gitRowPtrs)
	if err != nil {
		return nil, err
	}
	var out []AppInstance
	for _, g := range rows {
		if v, tagged, ahead := gitModuleVersion(g.describe, g.date); tagged && ahead == 0 {
			out = append(out, AppInstance{Host: g.host, Name: g.repo, Version: v, Path: g.path, Ecosystem: "git"})
		}
	}
	return out, nil
}

// GitModuleRepos lists the repositories of the git checkout modules whose names may be sent to GitHub (advisory fetch).
func (s *Store) GitModuleRepos(ctx context.Context) ([]string, error) {
	return queryStrings(ctx, s.q(), `SELECT DISTINCT module_repo FROM git_checkouts WHERE module_repo<>'' AND public_remote=1 ORDER BY module_repo`)
}

// gitModules lists the git checkout modules of the hosts in sc (one host when host is not ""), with their open findings.
// Only a checkout exactly at a tag is matched, so only it can have findings.
func (s *Store) gitModules(ctx context.Context, sc Scope, host string) ([]SoftwareModule, error) {
	out, err := s.gitViews(ctx, sc, host)
	if err != nil {
		return nil, err
	}
	for i := range out {
		m := &out[i]
		if !m.exactTag {
			continue
		}
		if err := s.q().QueryRowContext(ctx, `SELECT COUNT(*) FROM findings WHERE host=?1 AND ecosystem=?2 AND pkg=?3 AND installed=?4 AND NOT `+activeNotAffectedSQL("?5"),
			m.Host, EcoGitHubRepo, m.Identity, m.Version, s.nowStr()).Scan(&m.Open); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// gitViews builds the git checkout modules (without the finding counts).
func (s *Store) gitViews(ctx context.Context, sc Scope, host string) ([]SoftwareModule, error) {
	rows, err := queryAllPtrs(ctx, s.q(), `SELECT `+gitRowCols+` FROM git_checkouts g
JOIN hosts h ON h.name=g.host WHERE g.module_repo<>'' AND (?2='' OR g.host=?2) AND `+hostScopeSQL("g.host", "?1")+` ORDER BY g.host, g.path`,
		gitRowPtrs, sc.json(), host)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	p := s.advisories
	var sources map[string]AdvisorySource
	var review []ReviewItem
	if p.Enabled {
		if sources, err = s.AdvisorySources(ctx); err != nil {
			return nil, err
		}
		if review, err = s.advisoryReview(ctx, host); err != nil {
			return nil, err
		}
	}
	langOK, err := s.langCurrentHosts(ctx)
	if err != nil {
		return nil, err
	}
	ctxd := gitCoverageData{policy: p, sources: sources, review: review, langOK: langOK, now: s.now()}
	out := make([]SoftwareModule, 0, len(rows))
	for _, g := range rows {
		out = append(out, gitModuleView(g, ctxd))
	}
	return out, nil
}

// gitGaps counts, per host, the git checkout and private repository modules that are not covered: each is a gap of the host like an application
// without a CVE source.
func (s *Store) gitGaps(ctx context.Context) (map[string]int, error) {
	ms, err := s.gitViews(ctx, AllScope, "")
	if err != nil {
		return nil, err
	}
	out := map[string]int{}
	for _, m := range ms {
		if m.Coverage != ModCovered {
			out[m.Host]++
		}
	}
	projects, err := s.projectModules(ctx, AllScope, "", false)
	if err != nil {
		return nil, err
	}
	for _, m := range projects {
		if m.Coverage != ModCovered {
			out[m.Host]++
		}
	}
	return out, nil
}

// gitCoverageData is what the coverage of a git module is decided from.
type gitCoverageData struct {
	policy  AdvisoryPolicy
	sources map[string]AdvisorySource
	review  []ReviewItem
	langOK  map[string]bool
	now     time.Time
}

// gitModuleView builds the module of one checkout: purl, evidence, coverage and reason.
func gitModuleView(g gitRow, d gitCoverageData) SoftwareModule {
	v, tagged, ahead := gitModuleVersion(g.describe, g.date)
	m := SoftwareModule{Host: g.host, Source: ModSourceGit, Identity: g.repo, Version: v, Path: g.path, Coverage: ModNotCovered, exactTag: tagged && ahead == 0}
	if tagged {
		m.PURL = "pkg:github/" + g.repo + "@" + v
	}
	m.Evidence = fmt.Sprintf("Git checkout at %s: origin github.com/%s, HEAD %s", g.path, g.repo, short(g.head))
	var reasons []string
	switch {
	case tagged && ahead < 0:
		m.Evidence += ", commits after the tag " + v
		reasons = append(reasons, "the checkout is after the tag "+v+", not exactly that release")
	case tagged && ahead > 0:
		m.Evidence += fmt.Sprintf(", %d commits after the tag %s", ahead, v)
		reasons = append(reasons, fmt.Sprintf("the checkout is %d commits after the tag %s, not exactly that release", ahead, v))
	case tagged:
		m.Evidence += ", at the tag " + v
	default:
		m.Evidence += ", no tag; the version is the date of the HEAD commit"
		reasons = append(reasons, "the checkout has no tag, so its version is a commit date: no advisory range can be compared with it")
	}
	if !g.current {
		reasons = append(reasons, "the git checkout list of this host is old, so the checkout may have changed")
	}
	reasons = append(reasons, gitAdvisoryReasons(g, v, d)...)
	if len(reasons) == 0 {
		m.Coverage, m.Reason = ModCovered, "matched to the GitHub security advisories of "+g.repo
	} else {
		m.Reason = strings.Join(reasons, "; ")
	}
	return m
}

// gitAdvisoryReasons says what keeps the advisory match of a checkout from being trusted (nothing = trusted).
func gitAdvisoryReasons(g gitRow, version string, d gitCoverageData) []string {
	if !d.policy.Enabled {
		return []string{"the GitHub advisory source is off"}
	}
	var reasons []string
	if src, seen := d.sources[g.repo]; (!seen || src.LastOK == "") && !g.public {
		reasons = append(reasons, "the origin is not a public https://github.com URL, so PatchSight does not ask GitHub about this repository")
	} else if !seen || src.LastOK == "" {
		reasons = append(reasons, "the advisories of "+g.repo+" are not fetched yet")
	} else if ok, _ := time.Parse(time.RFC3339Nano, src.LastOK); ok.IsZero() || d.now.Sub(ok) >= staleFactor*d.policy.Interval {
		reasons = append(reasons, "the advisories of "+g.repo+" are stale, last success "+src.LastOK)
	}
	if !d.langOK[g.host] {
		reasons = append(reasons, "the inventory of the host is not current, so the advisory match is not recomputed")
	}
	nrev := 0
	for _, r := range d.review {
		if r.Host == g.host && r.App == g.repo && r.Version == version {
			nrev++
		}
	}
	if nrev > 0 {
		reasons = append(reasons, fmt.Sprintf("%d advisories cannot be decided against this version (version scheme or range not comparable)", nrev))
	}
	return reasons
}

// langCurrentHosts returns the hosts whose language inventory is current.
func (s *Store) langCurrentHosts(ctx context.Context) (map[string]bool, error) {
	hs, err := queryStrings(ctx, s.q(), `SELECT name FROM hosts WHERE lang_state='ok'`)
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(hs))
	for _, h := range hs {
		out[h] = true
	}
	return out, nil
}

// short is the first 12 characters of a commit id.
func short(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}
