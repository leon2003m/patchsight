// Package projectrepo links own projects to the hosts that run them and reads the lock files of their private
// Forgejo or Gitea repositories, read only ([project_repos], docs/CONFIG.md). It never connects to a host. The
// dependencies are stored per link; the vulnerability scan of the host matches them.
package projectrepo

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/playbookrepo"
	"patchsight/internal/secret"
	"patchsight/internal/store"
)

// Limits of one repository.
const (
	maxLockFiles  = 30
	maxLockBytes  = 8 << 20
	maxDeps       = 5000
	maxReasonLen  = 600
	checkEvery    = time.Minute
	configSection = "project_repos"
)

// Project is a configured repository: it runs on the Hosts at Path, or, without Hosts, on every host where Path or
// the software module Module is detected. Only these repositories are read, and only for these hosts.
type Project struct {
	Repo, Path, Module, Ref string
	Hosts                   []string
}

// Options configures a Syncer.
type Options struct {
	APIURL string
	Token  secret.Secret
	// AutoLink takes the running version of a configured project from a git checkout of its hosts, when the origin of
	// the checkout is that repository on the server of APIURL or on one of OriginHosts. It never adds a repository.
	AutoLink    bool
	OriginHosts []string
	Projects    []Project
	Interval    time.Duration // between two reads of one link
	HTTP        *http.Client
	Log         *slog.Logger
	Now         func() time.Time
}

// Syncer keeps the stored links current.
type Syncer struct {
	o  Options
	st *store.Store
}

// New returns a Syncer. Repository names in o must have passed playbookrepo.ValidRepo.
func New(o Options, st *store.Store) *Syncer {
	if o.Interval <= 0 {
		o.Interval = time.Hour
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	return &Syncer{o: o, st: st}
}

// Run does one round immediately and then keeps going until ctx is done.
func (s *Syncer) Run(ctx context.Context) {
	for {
		if err := s.Once(ctx); err != nil && ctx.Err() == nil {
			s.o.Log.Error("project repositories", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(checkEvery):
		}
	}
}

// want is one link to keep and what to read for it.
type want struct {
	store.ProjectLink
	tag, commit, ref string // the version the host runs (checkout), or the configured ref
}

func (w want) key() [3]string { return [3]string{w.Host, w.Repo, w.Path} }

// result is what was read from one repository.
type result struct {
	ref, note, reason string
	files             []string
	deps              []store.ProjectDep
	failed            bool // the repository could not be read: keep what was known
	unparsed          bool // a lock file could not be parsed: keep the dependencies known before
}

// Once computes the links and reads what is new, changed or older than the interval.
func (s *Syncer) Once(ctx context.Context) error {
	wants, err := s.wants(ctx)
	if err != nil {
		return err
	}
	prev, err := s.st.ProjectLinks(ctx)
	if err != nil {
		return err
	}
	old := map[[3]string]store.ProjectLink{}
	for _, l := range prev {
		old[[3]string{l.Host, l.Repo, l.Path}] = l
	}
	now := s.o.Now().UTC()
	cache := map[string]result{}
	out := make([]store.ProjectLink, 0, len(wants))
	for _, w := range wants {
		o, known := old[w.key()]
		if known && o.Want == w.Want {
			if at, err := time.Parse(time.RFC3339, o.ReadAt); err == nil && now.Sub(at) < s.o.Interval {
				l := w.ProjectLink
				l.Ref, l.Note, l.Reason, l.Files, l.Deps, l.ReadAt = o.Ref, o.Note, o.Reason, o.Files, o.Deps, o.ReadAt
				out = append(out, l)
				continue
			}
		}
		ck := w.Repo + "\x00" + w.Want
		r, ok := cache[ck]
		if !ok {
			r = s.read(ctx, w)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			cache[ck] = r
			if r.failed {
				s.o.Log.Warn("project repository not read, keeping the last known dependencies", "repo", w.Repo, "reason", r.reason)
			} else {
				s.o.Log.Info("project repository read", "repo", w.Repo, "ref", r.ref, "files", len(r.files), "dependencies", len(r.deps))
			}
		}
		l := w.ProjectLink
		l.ReadAt = now.Format(time.RFC3339)
		l.Ref, l.Note, l.Reason, l.Files, l.Deps = r.ref, r.note, r.reason, r.files, r.deps
		switch {
		case r.failed && known:
			l.Ref, l.Files, l.Deps = o.Ref, o.Files, o.Deps
		case r.unparsed && known:
			// a broken lock file must not drop the findings of what it listed before
			l.Deps, l.Reason = keepDeps(r.deps, o.Deps, l.Reason)
		}
		out = append(out, l)
	}
	for i := range out { // as the store reads them back, so that an unchanged round writes nothing
		if out[i].Files == nil {
			out[i].Files = []string{}
		}
		if out[i].Deps == nil {
			out[i].Deps = []store.ProjectDep{}
		}
	}
	if reflect.DeepEqual(prev, out) {
		return nil
	}
	return s.st.SaveProjectLinks(ctx, out)
}

// keepDeps returns the dependencies read now plus those known before, and the reason with a note when some were kept.
func keepDeps(read, old []store.ProjectDep, reason string) ([]store.ProjectDep, string) {
	key := func(d store.ProjectDep) [3]string { return [3]string{d.Ecosystem, d.Name, d.Version} }
	seen := make(map[[3]string]bool, len(read)+len(old))
	out := slices.Clone(read) // read is shared by the links of one repository
	for _, d := range out {
		seen[key(d)] = true
	}
	for _, d := range old {
		if !seen[key(d)] && len(out) < maxDeps {
			seen[key(d)] = true
			out = append(out, d)
		}
	}
	if len(out) == len(read) {
		return out, reason
	}
	slices.SortFunc(out, compareDeps)
	return out, bounded("the dependencies known before are kept; " + reason)
}

func compareDeps(a, b store.ProjectDep) int {
	return slices.Compare([]string{a.Ecosystem, a.Name, a.Version}, []string{b.Ecosystem, b.Name, b.Version})
}

// wantVersion is part of Want: raise it when the reading changes, so that stored links are read again at once.
const wantVersion = "2"

// wants lists the links: the configured projects, refined by the git checkouts of their hosts. A checkout never adds
// a repository or a host that the config does not name, because the host chooses what its checkout reports. At the
// same host, repository and path the checkout wins over a configured project without ref: it knows the version.
func (s *Syncer) wants(ctx context.Context) ([]want, error) {
	seen := map[[3]string]int{}          // key -> index in out
	configured := map[[2]string]string{} // host, repository in lower case -> repository as configured
	var out []want
	add := func(w want) {
		w.Want = strings.Join([]string{wantVersion, w.Head, w.tag, w.commit, w.ref}, "|")
		i, ok := seen[w.key()]
		switch {
		case !ok:
			seen[w.key()] = len(out)
			out = append(out, w)
		case w.Source == store.LinkCheckout && out[i].Source == store.LinkConfig && out[i].ref == "":
			out[i] = w
		}
	}
	for _, p := range s.o.Projects {
		paths := map[string]string{}
		if len(p.Hosts) > 0 {
			hosts, err := s.st.ProjectHosts(ctx, p.Hosts)
			if err != nil {
				return nil, err
			}
			path := strings.TrimRight(p.Path, "/")
			if path == "" {
				path = p.Module
			}
			for _, h := range hosts {
				paths[h] = path
			}
		} else {
			var err error
			if paths, err = s.st.ProjectHostPaths(ctx, p.Path, p.Module); err != nil {
				return nil, err
			}
		}
		for h, path := range paths {
			configured[[2]string{h, strings.ToLower(p.Repo)}] = p.Repo
			add(want{ProjectLink: store.ProjectLink{Host: h, Repo: p.Repo, Path: path, Source: store.LinkConfig, Version: p.Ref}, ref: p.Ref})
		}
	}
	if s.o.AutoLink {
		cs, err := s.st.ProjectCheckouts(ctx)
		if err != nil {
			return nil, err
		}
		for _, c := range cs {
			repo := configured[[2]string{c.Host, strings.ToLower(s.repoOfRemote(c.Remote))}]
			if repo == "" {
				continue
			}
			w := want{ProjectLink: store.ProjectLink{Host: c.Host, Repo: repo, Path: c.Path, Source: store.LinkCheckout, Head: c.Head}, commit: c.Head}
			w.Version = c.Head[:min(len(c.Head), 12)]
			if tag, ahead := inventory.GitTagVersion(c.Describe); c.Describe != "" && !ahead {
				w.tag, w.Version = c.Describe, tag
			}
			add(w)
		}
	}
	slices.SortFunc(out, func(a, b want) int {
		ka, kb := a.key(), b.key()
		return slices.Compare(ka[:], kb[:])
	})
	return out, nil
}

// repoOfRemote returns "owner/name" when the remote is a repository of the configured server, else "".
func (s *Syncer) repoOfRemote(remote string) string {
	u, err := url.Parse(inventory.StripURLCredentials(remote))
	api, aerr := url.Parse(s.o.APIURL)
	if err != nil || aerr != nil || u.Host == "" {
		return ""
	}
	p := u.Path
	web := u.Scheme == "http" || u.Scheme == "https"
	switch {
	case web && strings.EqualFold(u.Host, api.Host):
		var ok bool
		if p, ok = strings.CutPrefix(p, strings.TrimRight(api.Path, "/")+"/"); !ok {
			return ""
		}
	case !web && strings.EqualFold(u.Hostname(), api.Hostname()):
	case slices.ContainsFunc(s.o.OriginHosts, func(h string) bool { return strings.EqualFold(h, u.Hostname()) }):
	default:
		return ""
	}
	p = strings.TrimSuffix(strings.Trim(p, "/"), ".git")
	if !playbookrepo.ValidRepo(p) {
		return ""
	}
	return p
}

// read reads the lock files of the repository of w.
func (s *Syncer) read(ctx context.Context, w want) result {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	c := playbookrepo.New(playbookrepo.Options{APIURL: s.o.APIURL, Repo: w.Repo, Token: s.o.Token, HTTP: s.o.HTTP, Section: configSection})
	fail := func(err error) result {
		return result{failed: true, reason: bounded("the repository could not be read: " + err.Error())}
	}
	def, err := c.DefaultBranch(ctx)
	if err != nil {
		return fail(err)
	}
	var r result
	var sha string
	var gaps []string
	try := func(kind, name string) error {
		if sha != "" || name == "" {
			return nil
		}
		id, err := c.Resolve(ctx, kind, name)
		if errors.Is(err, playbookrepo.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		sha, r.ref = id, kind+" "+name
		return nil
	}
	// The commit that the host runs comes before the tag: a tag can be moved to another commit.
	for _, t := range []struct{ kind, name string }{
		{playbookrepo.RefCommit, w.commit}, {playbookrepo.RefTag, w.tag},
		{playbookrepo.RefTag, w.ref}, {playbookrepo.RefBranch, w.ref}, {playbookrepo.RefCommit, w.ref},
	} {
		if err := try(t.kind, t.name); err != nil {
			return fail(err)
		}
	}
	switch {
	case sha == "":
		switch {
		case w.ref != "":
			return result{failed: true, reason: bounded("the repository has no tag, branch or commit " + w.ref)}
		case w.commit != "" || w.tag != "":
			gaps = append(gaps, "the repository has neither the tag nor the commit that the host runs, so the default branch "+def+" was read")
		default:
			r.note = "read from the default branch: the version that runs is not known"
		}
		if err := try(playbookrepo.RefBranch, def); err != nil {
			return fail(err)
		}
		if sha == "" {
			return fail(errors.New("the default branch was not found"))
		}
	case w.commit != "" && strings.HasPrefix(r.ref, playbookrepo.RefTag+" "):
		gaps = append(gaps, "the repository does not have the commit that the host runs, so the "+r.ref+" was read")
	case w.ref != "" && strings.HasPrefix(r.ref, playbookrepo.RefBranch+" "):
		r.note = "read from the " + r.ref + ", which moves: the version that runs is not known"
	}
	files, truncated, err := c.Tree(ctx, sha)
	if err != nil {
		return fail(err)
	}
	read, more := selectFiles(files)
	gaps = append(gaps, more...)
	if truncated {
		gaps = append(gaps, "the file list of the repository is not complete")
	}
	if len(read) > maxLockFiles {
		gaps = append(gaps, "more than "+strconv.Itoa(maxLockFiles)+" lock files")
		read = read[:maxLockFiles]
	}
	content := map[string][]byte{}
	for _, f := range read {
		b, err := c.FileAt(ctx, sha, f, maxLockBytes)
		if err != nil {
			return fail(err)
		}
		content[f] = b
	}
	seen := map[store.ProjectDep]bool{}
	for _, f := range read {
		p, more, err := parseLock(f, content)
		if err != nil {
			gaps = append(gaps, err.Error())
			r.unparsed = true
			continue
		}
		gaps = append(gaps, more...)
		r.files = append(r.files, f)
		for _, d := range p.deps {
			sd := store.ProjectDep{Ecosystem: d.Ecosystem, Name: d.Name, Version: d.Version}
			if !seen[sd] {
				seen[sd] = true
				sd.File = d.Path
				r.deps = append(r.deps, sd)
			}
		}
	}
	if len(read) == 0 {
		gaps = append(gaps, "no supported lock file (go.mod, go.sum, composer.lock, package-lock.json, requirements.txt, poetry.lock, Cargo.lock, Gemfile.lock)")
	}
	slices.SortFunc(r.deps, compareDeps)
	if len(r.deps) > maxDeps {
		gaps = append(gaps, "more than "+strconv.Itoa(maxDeps)+" dependencies, the rest is not matched")
		r.deps = r.deps[:maxDeps]
	}
	r.reason = bounded(strings.Join(gaps, "; "))
	return r
}

// bounded makes a reason fit for the UI (one line, limited).
func bounded(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if len(s) > maxReasonLen {
		s = strings.ToValidUTF8(s[:maxReasonLen], "") + " ..."
	}
	return s
}
