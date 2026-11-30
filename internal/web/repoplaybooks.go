package web

import (
	"slices"
	"sort"
	"strings"

	"patchsight/internal/playbook"
	"patchsight/internal/playbookrepo"
	"patchsight/internal/store"
)

// PlaybookRepoAdvisor is *playbookrepo.Checker. Both methods answer from
// memory; a page load never reads the repository.
type PlaybookRepoAdvisor interface {
	Recommend(playbookrepo.Need) []playbookrepo.Rec
	Status() playbookrepo.Status
}

// maxAppGroups bounds the application groups of one host page.
const maxAppGroups = 30

// repoRow is one suggested playbook as the pages show it. Every text is a
// fixed string, a validated name or text that the template escapes.
type repoRow struct {
	Path, Name, Description string
	Source                  string // "configured" | "header" | "ai"
	TemplateState           playbookrepo.TemplateState
	Templates               []playbookrepo.TemplateRef
}

type repoGroup struct {
	Title string
	Rows  []repoRow
}

// repoView is the "suggested playbooks" section.
type repoView struct {
	Groups []repoGroup
	Note   string
}

type repoNeed struct {
	title string
	need  playbookrepo.Need
}

// buildRepoView answers each need with the configured catalog entries that
// fit (shown first) and the repository recommendations, up to
// playbookrepo.MaxRecs per need, one path once.
func (s *Server) buildRepoView(needs []repoNeed) *repoView {
	if s.playbookRepo == nil || len(needs) == 0 {
		return nil
	}
	v := &repoView{}
	for _, n := range needs {
		g := repoGroup{Title: n.title}
		if s.playbook != nil {
			if a := s.playbook.Advise(n.need.Fix); a.Kind == playbook.Fits {
				for _, r := range a.Results {
					g.Rows = append(g.Rows, repoRow{Path: r.Playbook, Name: r.Name, Description: "Reviewed template of the configured catalog.", Source: "configured",
						TemplateState: playbookrepo.TemplateFound,
						Templates:     []playbookrepo.TemplateRef{{ID: r.TemplateID, Name: r.Name, Link: a.Links[r.Name]}}})
				}
			}
		}
		for _, r := range s.playbookRepo.Recommend(n.need) {
			if slices.ContainsFunc(g.Rows, func(x repoRow) bool { return x.Source == "configured" && playbookrepo.SamePlaybook(x.Path, r.Path) }) {
				continue
			}
			g.Rows = append(g.Rows, repoRow{Path: r.Path, Name: r.Name, Description: r.Description, Source: string(r.Source),
				TemplateState: r.TemplateState, Templates: r.Templates})
		}
		if len(g.Rows) > playbookrepo.MaxRecs {
			g.Rows = g.Rows[:playbookrepo.MaxRecs]
		}
		v.Groups = append(v.Groups, g)
	}
	st := s.playbookRepo.Status()
	switch {
	case !st.Attempted:
		v.Note = "The playbook repository has not been read yet."
	case st.Err != "":
		v.Note = st.Err + ". The suggestions may be out of date."
	}
	return v
}

// hostRepoNeeds lists the problems of a host that a playbook could help with,
// from the counts of the host page (already limited to what the viewer sees).
func hostRepoNeeds(h *store.HostDetail) []repoNeed {
	var out []repoNeed
	if h.CriticalActionable > 0 {
		out = append(out, repoNeed{"Fixable critical OS vulnerabilities", playbookrepo.Need{Fix: playbook.FixOSUpdate}})
	}
	if h.CriticalRebootNeeded > 0 {
		out = append(out, repoNeed{"Fixed, reboot pending", playbookrepo.Need{Fix: playbook.FixReboot}})
	}
	if h.CriticalOrphaned > 0 {
		out = append(out, repoNeed{"Orphaned packages: remove or replace", playbookrepo.Need{Fix: playbook.FixPackageRemove}})
	}
	if h.CriticalNoFix > 0 || h.VulnNoFix > 0 {
		out = append(out,
			repoNeed{"No fix available: disable the service", playbookrepo.Need{Fix: playbook.FixDisableSvc}},
			repoNeed{"No fix available: limit access", playbookrepo.Need{Fix: playbook.FixIPLimit}})
	}
	apps := map[string]bool{}
	add := func(raw string) {
		if a := playbookrepo.AppShortName(raw); a != "" {
			apps[a] = true
		}
	}
	for _, a := range h.AppViews {
		if len(a.Findings) > 0 {
			add(a.Name)
		}
	}
	for _, f := range h.Lang.Findings {
		add(f.Pkg)
	}
	for _, c := range h.ContainerViews {
		if c.Total > 0 {
			add(c.ImageRef)
		}
	}
	names := make([]string, 0, len(apps))
	for a := range apps {
		names = append(names, a)
	}
	sort.Strings(names)
	if len(names) > maxAppGroups {
		names = names[:maxAppGroups]
	}
	for _, a := range names {
		out = append(out, repoNeed{"Findings in " + strings.ToLower(a), playbookrepo.Need{Fix: playbook.FixStackUpdate, App: a}})
	}
	return out
}
