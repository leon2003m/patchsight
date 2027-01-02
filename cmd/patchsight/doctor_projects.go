package main

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"patchsight/internal/config"
	"patchsight/internal/store"
)

// projectReadMaxAge is the age from which the last read of a project repository is a WARN.
const projectReadMaxAge = 24 * time.Hour

// projectReposCheck reports the own projects in private repositories ([project_repos]). It is OK only when
// every link was read lately, scanned and is covered, and every configured project has a link: a missing
// row is never clean. Links of parked hosts are left out.
func projectReposCheck(c config.ProjectRepos, f store.DoctorFacts, factsErr error, now time.Time) docCheck {
	const what = "project repositories"
	const hint = "Read the reason per repository. Check api_url, the read token, the repository name and the vulnerability scan of the host (docs/CONFIG.md [project_repos])."
	if !c.Enabled {
		return docCheck{Status: docOK, Fact: what + ": not configured ([project_repos] enabled = false)"}
	}
	if factsErr != nil {
		return docCheck{Status: docWarn, Fact: what + " are on, state unknown: the database was not read", Next: "Fix the database check first."}
	}
	parked := map[string]bool{}
	for _, p := range f.Parked {
		parked[p.Name] = true
	}
	// hosts with the same state of the same repository share one entry
	var order []feedLine
	hosts := map[feedLine][]string{}
	add := func(repo, host, state string, warn bool) {
		k := feedLine{text: oneLine(repo) + "\x00" + state, warn: warn}
		if _, ok := hosts[k]; !ok {
			order = append(order, k)
		}
		hosts[k] = append(hosts[k], oneLine(host))
	}
	for _, l := range f.ProjectLinks {
		if parked[l.Host] {
			continue
		}
		warn := !l.Covered || !l.Scanned
		read := "never read"
		if at, err := time.Parse(time.RFC3339, l.ReadAt); err != nil {
			warn = true
		} else {
			read = "read " + age(now.Sub(at)) + " ago"
			if now.Sub(at) > projectReadMaxAge {
				warn = true
				read += " (stale, more than " + age(projectReadMaxAge) + ")"
			}
		}
		state := fmt.Sprintf("%s, %d files, %d deps, ", read, l.Files, l.Deps)
		if l.Scanned {
			state += "scanned"
		} else {
			state += "not scanned"
		}
		// the reason of a covered link only describes the match, so it is left out
		if !l.Covered {
			state += ": " + oneLine(l.Reason)
		}
		add(l.Repo, l.Host, state, warn)
	}
	for _, p := range c.Projects {
		linked := func(host string) bool {
			return slices.ContainsFunc(f.ProjectLinks, func(l store.DoctorProjectLink) bool {
				return l.Repo == p.Repo && (host == "" || l.Host == host) &&
					(p.Path == "" || strings.TrimRight(l.Path, "/") == strings.TrimRight(p.Path, "/"))
			})
		}
		if len(p.Hosts) == 0 {
			if !linked("") {
				add(p.Repo, "", "never read: no host has the path or module of this project", true)
			}
			continue
		}
		for _, h := range p.Hosts {
			if !parked[h] && !linked(h) {
				add(p.Repo, h, "never read", true)
			}
		}
	}
	if len(order) == 0 {
		return docCheck{Status: docWarn, Fact: what + " are on, but no project is linked to a host: nothing is covered",
			Next: "Add [[project_repos.project]] entries (only configured repositories are read), then wait some minutes (docs/CONFIG.md [project_repos])."}
	}
	lines := make([]feedLine, len(order))
	for i, k := range order {
		repo, state, _ := strings.Cut(k.text, "\x00")
		names := hosts[k]
		if len(names) == 1 && names[0] == "" {
			lines[i] = feedLine{text: repo + ": " + state, warn: k.warn}
			continue
		}
		on := strings.Join(names[:min(len(names), store.DoctorNotCoveredMax)], ", ")
		if more := len(names) - store.DoctorNotCoveredMax; more > 0 {
			on += fmt.Sprintf(" and %d more", more)
		}
		lines[i] = feedLine{text: repo + " on " + on + ": " + state, warn: k.warn}
	}
	return feedsCheck(what, lines, hint)
}
