package advisory

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"time"

	"patchsight/internal/llm"
	"patchsight/internal/store"
)

// Repository detection: for a detected composer application without a mapping
// PatchSight looks for candidate repositories and VERIFIES each one
// deterministically. Only verified candidates are stored and shown, and only
// as suggestions: nothing counts for coverage until an admin confirms one in
// the UI (store.ConfirmAppRepo). Candidates that fail verification are only
// counted and logged.

const (
	// DefaultMaxPerCycle is how many applications one detection round looks at
	// (each costs a handful of GitHub requests).
	DefaultMaxPerCycle = 3
	maxSuggestions     = 3 // verified suggestions kept per application
	maxAICandidates    = 3
	rateLimitPause     = 15 * time.Minute
)

// RepoAPI is what verification needs from the GitHub client (fakeable in tests).
type RepoAPI interface {
	Repo(ctx context.Context, repo string) (RepoInfo, error)
	HasTag(ctx context.Context, repo, tag string) (bool, error)
	ComposerName(ctx context.Context, repo, ref string) (string, error)
	SearchRepos(ctx context.Context, q string) ([]string, error)
}

// SourceLookup is *Packagist.
type SourceLookup interface {
	SourceRepo(ctx context.Context, name string) (string, error)
}

// Proposer is the local AI's candidate list (llm.RepoSuggester); its raw answer
// is parsed by ParseRepoCandidates.
type Proposer interface {
	Suggest(ctx context.Context, composerName string) (string, error)
}

// Detector finds and verifies repository candidates.
type Detector struct {
	GitHub      RepoAPI
	Packagist   SourceLookup // nil = packagist lookup off
	AI          Proposer     // nil = no AI fallback
	Store       *store.Store
	Interval    time.Duration // between two detection runs for one application
	MaxPerCycle int           // applications per round; 0 = DefaultMaxPerCycle
	Log         *slog.Logger
	now         func() time.Time
	pausedUntil time.Time
}

// Run does one round immediately and then every checkEvery until ctx is done.
func (d *Detector) Run(ctx context.Context) {
	for {
		d.Once(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(checkEvery):
		}
	}
}

func (d *Detector) clock() time.Time {
	if d.now != nil {
		return d.now()
	}
	return time.Now()
}

// Once looks at the applications that are due, at most MaxPerCycle of them.
func (d *Detector) Once(ctx context.Context) {
	if d.clock().Before(d.pausedUntil) {
		return
	}
	apps, err := d.Store.DetectApps(ctx)
	if err != nil {
		d.Log.Error("repo detection: list applications", "err", err)
		return
	}
	rejected, err := d.Store.RejectedRepos(ctx)
	if err != nil {
		d.Log.Error("repo detection: read rejections", "err", err)
		return
	}
	type entry struct {
		name, version string
		checked       string
		best          Version
		known         bool
	}
	var order []string
	byName := map[string]*entry{}
	for _, a := range apps {
		e := byName[a.Name]
		if e == nil {
			e = &entry{name: a.Name, version: "unknown", checked: a.CheckedAt}
			byName[a.Name] = e
			order = append(order, a.Name)
		}
		if v, err := ParseVersion(a.Version); err == nil && (!e.known || v.Compare(e.best) > 0) {
			e.best, e.known, e.version = v, true, a.Version
		}
	}
	limit := d.MaxPerCycle
	if limit <= 0 {
		limit = DefaultMaxPerCycle
	}
	done := 0
	for _, n := range order {
		if done >= limit || ctx.Err() != nil {
			return
		}
		e := byName[n]
		if e.checked != "" {
			if t, err := time.Parse(time.RFC3339Nano, e.checked); err == nil && d.clock().Sub(t) < d.Interval {
				continue
			}
		}
		done++
		sugs, unverified, err := d.detect(ctx, e.name, e.version, rejected)
		note := ""
		if errors.Is(err, ErrRateLimited) {
			d.Log.Warn("repo detection paused: GitHub rate limit", "pause", rateLimitPause)
			d.pausedUntil = d.clock().Add(rateLimitPause)
			return
		}
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			d.Log.Warn("repo detection failed", "app", e.name, "err", err)
			note = "error: " + clean(err.Error(), 100)
		}
		if err := d.Store.SaveSuggestions(ctx, e.name, sugs, unverified, note); err != nil {
			d.Log.Error("repo detection: save", "app", e.name, "err", err)
			continue
		}
		d.Log.Info("repo detection", "app", e.name, "suggestions", len(sugs), "unverified", unverified)
	}
}

// detect returns the verified suggestions for one application and the number of
// candidates that did not verify.
func (d *Detector) detect(ctx context.Context, name, version string, rejected map[string]bool) ([]store.RepoSuggestion, int, error) {
	seen := map[string]bool{}
	var sugs []store.RepoSuggestion
	unverified := 0
	try := func(repo, source string) error {
		key := strings.ToLower(repo)
		if !ValidRepo(repo) || seen[key] || rejected[name+" "+key] || rejected[name+" "+repo] {
			return nil
		}
		seen[key] = true
		sug, reason, err := d.verify(ctx, name, version, repo, source)
		if err != nil {
			return err
		}
		if reason != "" {
			unverified++
			d.Log.Info("repo candidate not verified", "app", name, "repo", repo, "source", source, "reason", reason)
			return nil
		}
		if len(sugs) < maxSuggestions {
			sugs = append(sugs, sug)
		}
		return nil
	}

	// Stage 1: packagist (only when enabled).
	if d.Packagist != nil {
		repo, err := d.Packagist.SourceRepo(ctx, name)
		if err != nil {
			d.Log.Warn("packagist lookup failed", "app", name, "err", err)
		} else if repo != "" {
			if err := try(repo, store.SuggestPackagist); err != nil {
				return sugs, unverified, err
			}
		}
	}
	// A repository counts as verified only when Packagist names it. The other
	// stages prove only that the repository claims the name (the owner writes
	// composer.json), so they still run and list alternatives.
	hasPackagist := func() bool {
		for _, s := range sugs {
			if s.Source == store.SuggestPackagist {
				return true
			}
		}
		return false
	}
	// Stage 2: the composer name itself as owner/name.
	if !hasPackagist() {
		if err := try(name, store.SuggestDirect); err != nil {
			return sugs, unverified, err
		}
	}
	// Stage 3: GitHub search by the package name, the top few hits only.
	if !hasPackagist() {
		_, pkg, _ := strings.Cut(name, "/")
		hits, err := d.GitHub.SearchRepos(ctx, pkg)
		if err != nil {
			if errors.Is(err, ErrRateLimited) {
				return sugs, unverified, err
			}
			d.Log.Warn("repo search failed", "app", name, "err", err)
		}
		for _, h := range hits {
			if err := try(h, store.SuggestSearch); err != nil {
				return sugs, unverified, err
			}
		}
	}
	// Stage 4: the local AI proposes names, which go through the same verification.
	if len(sugs) == 0 && d.AI != nil {
		raw, err := d.AI.Suggest(ctx, name)
		if errors.Is(err, llm.ErrDeferred) || errors.Is(err, llm.ErrOffline) {
			// Budget, quiet hours or AI offline: no AI candidates this round. The result of
			// stages 1-3 is saved and the next application goes on.
			return sugs, unverified, nil
		}
		if err != nil {
			d.Log.Warn("repo AI candidates failed", "app", name)
		} else {
			cands := ParseRepoCandidates(raw)
			if cands == nil {
				unverified++ // malformed answer: dropped
			}
			for _, c := range cands {
				if err := try(c, store.SuggestAI); err != nil {
					return sugs, unverified, err
				}
			}
		}
	}
	return sugs, unverified, nil
}

// verify checks one candidate. reason != "" means "not verified" (a fixed
// phrase). err is a transient problem (rate limit, network) that ends the
// attempt for this application.
func (d *Detector) verify(ctx context.Context, name, version, repo, source string) (store.RepoSuggestion, string, error) {
	info, err := d.GitHub.Repo(ctx, repo)
	switch {
	case errors.Is(err, ErrNotFound):
		return store.RepoSuggestion{}, "repository not found", nil
	case err != nil:
		return store.RepoSuggestion{}, "", err
	}
	if info.Fork {
		return store.RepoSuggestion{}, "repository is a fork", nil
	}
	sug := store.RepoSuggestion{Name: name, Repo: info.Repo, Source: source, Archived: info.Archived, Version: version, TagState: store.TagUnknown}
	ref := ""
	if version != "unknown" {
		sug.TagState = store.TagMissing
		bare := strings.TrimPrefix(version, "v")
		for _, tag := range []string{bare, "v" + bare} {
			if !reTagName.MatchString(tag) {
				continue
			}
			ok, err := d.GitHub.HasTag(ctx, info.Repo, tag)
			if err != nil {
				return store.RepoSuggestion{}, "", err
			}
			if ok {
				sug.TagState, ref = store.TagFound, tag
				break
			}
		}
	}
	if ref == "" {
		if ref = info.DefaultBranch; ref == "" {
			return store.RepoSuggestion{}, "no default branch", nil
		}
	}
	got, err := d.GitHub.ComposerName(ctx, info.Repo, ref)
	switch {
	case errors.Is(err, ErrNotFound):
		return store.RepoSuggestion{}, "no composer.json", nil
	case errors.Is(err, ErrRateLimited):
		return store.RepoSuggestion{}, "", err
	case err != nil:
		// Detection is advisory: unreadable metadata means no suggestion, not a failed scan.
		return store.RepoSuggestion{}, "composer.json unreadable", nil //nolint:nilerr
	}
	if got != name {
		return store.RepoSuggestion{}, "composer name differs", nil
	}
	sug.Ref = ref
	return sug, "", nil
}

// ParseRepoCandidates reads the AI's answer strictly: exactly the schema, no
// unknown fields, no trailing data. Anything that is not a valid owner/name is
// dropped, at most maxAICandidates are kept. nil = the answer was malformed (an
// empty but well-formed answer returns an empty non-nil slice).
func ParseRepoCandidates(raw string) []string {
	var v struct {
		Repos []string `json:"repos"`
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		return nil
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil
	}
	out := []string{}
	seen := map[string]bool{}
	for _, r := range v.Repos {
		r = strings.TrimSpace(r)
		if ValidRepo(r) && !seen[strings.ToLower(r)] && len(out) < maxAICandidates {
			seen[strings.ToLower(r)] = true
			out = append(out, r)
		}
	}
	return out
}
