package main

import (
	"strings"
	"testing"
	"time"

	"patchsight/internal/config"
	"patchsight/internal/store"
)

func TestDoctorProjectRepos(t *testing.T) {
	on := func(c *config.Config) {
		c.ProjectRepos.Enabled = true
		c.ProjectRepos.Projects = []config.ProjectRepo{{Repo: "org/app", Path: "/opt/app", Hosts: []string{"host-a"}}}
	}
	link := func(mut func(*store.DoctorProjectLink)) []store.DoctorProjectLink {
		l := store.DoctorProjectLink{Host: "host-a", Repo: "org/app", Path: "/opt/app", ReadAt: docNow.Add(-time.Hour).Format(time.RFC3339),
			Files: 2, Deps: 40, Scanned: true, Covered: true, Reason: "matched"}
		if mut != nil {
			mut(&l)
		}
		return []store.DoctorProjectLink{l}
	}
	cases := []struct {
		name   string
		mutate func(*config.Config)
		links  []store.DoctorProjectLink
		parked []store.ParkedHost
		want   string
		in     []string
	}{
		{name: "off", want: docOK, in: []string{"not configured"}},
		{name: "ok", mutate: on, links: link(nil), want: docOK, in: []string{"org/app on host-a: read 1h ago, 2 files, 40 deps, scanned"}},
		{name: "never read", mutate: on, want: docWarn, in: []string{"org/app on host-a: never read"}},
		{name: "never read, no host detected", mutate: func(c *config.Config) {
			on(c)
			c.ProjectRepos.Projects[0].Hosts = nil
		}, want: docWarn, in: []string{"org/app: never read: no host has the path"}},
		{name: "one configured host has no row", mutate: func(c *config.Config) {
			on(c)
			c.ProjectRepos.Projects[0].Hosts = []string{"host-a", "host-b"}
		}, links: link(nil), want: docWarn, in: []string{"org/app on host-b: never read", "org/app on host-a: read 1h ago"}},
		{name: "empty read time", mutate: on, links: link(func(l *store.DoctorProjectLink) { l.ReadAt = "" }), want: docWarn, in: []string{"never read"}},
		{name: "error", mutate: on, links: link(func(l *store.DoctorProjectLink) {
			l.Covered, l.Reason = false, "the repository could not be read: HTTP 403"
		}), want: docWarn, in: []string{"HTTP 403"}},
		{name: "stale", mutate: on, links: link(func(l *store.DoctorProjectLink) { l.ReadAt = docNow.Add(-25 * time.Hour).Format(time.RFC3339) }),
			want: docWarn, in: []string{"read 25h ago (stale"}},
		{name: "not scanned", mutate: on, links: link(func(l *store.DoctorProjectLink) {
			l.Scanned, l.Covered, l.Reason = false, false, "no successful vulnerability scan with these dependencies yet"
		}), want: docWarn, in: []string{"40 deps, not scanned: no successful"}},
		{name: "nothing linked", mutate: func(c *config.Config) { c.ProjectRepos.Enabled = true }, want: docWarn, in: []string{"no project is linked"}},
		{name: "parked host", mutate: on, links: link(func(l *store.DoctorProjectLink) { l.Scanned, l.Covered = false, false }),
			parked: []store.ParkedHost{{Name: "host-a"}}, want: docWarn, in: []string{"no project is linked"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			facts := cryptoFacts(func(f *store.DoctorFacts) { f.ProjectLinks, f.Parked = c.links, c.parked })
			ch := runCheck(t, docCase{mutate: c.mutate, facts: facts}, "feed-projects")
			if ch.Status != c.want {
				t.Errorf("status %s, want %s (%s)", ch.Status, c.want, ch.Fact)
			}
			for _, s := range c.in {
				if !strings.Contains(ch.Fact, s) {
					t.Errorf("fact %q lacks %q", ch.Fact, s)
				}
			}
			if ch.Status != docOK && !strings.Contains(ch.Next, "[project_repos]") {
				t.Errorf("next %q", ch.Next)
			}
		})
	}
}
