package web

// AI hints (docs/ASSESSMENT.md, part 2).
//
// Display only. A hint is a pre-filled form that posts to the existing routes
// (POST /hosts/{name}/assess, POST /hosts/{name}/facts): nothing on these pages
// changes state by itself, and an admin must still choose or confirm the
// justification. Everything the AI wrote is escaped by the template and labelled
// as AI text.

import (
	"context"
	"slices"
	"strconv"
	"strings"

	"patchsight/internal/store"
)

// maxAIHostRows is how many hints the host page shows.
const maxAIHostRows = 20

// suggestedJustification is preselected in the confirm form: the CVE is only
// exploitable under a configuration the host does not have. The admin can change it.
const suggestedJustification = "vulnerable_code_not_in_execute_path"

// aiView is one hint with the data of its forms.
type aiView struct {
	Host, VulnID string
	S            *store.Suggestion
	Admin        bool
	CSRF         string
	Relies       []string // fact keys the confirm form relies on
	Note         string   // pre-filled: fact keys and values only, no AI text
	Justs        []string
	Selected     string
	DefaultDays  int
	MaxDays      int
}

func aiViewOf(d *pageData, host string, sg *store.Suggestion) aiView {
	return aiView{Host: host, VulnID: sg.VulnID, S: sg, Admin: d.Admin, CSRF: d.CSRF,
		Relies: store.RelyKeys(sg.Matched), Note: store.SuggestionNote(sg.Matched),
		Justs: store.Justifications, Selected: suggestedJustification, DefaultDays: d.DefaultDays, MaxDays: d.MaxDays}
}

// assessAIHint sets the hint of one CVE on the assessment page. An error or no
// hint leaves the page as it was: the AI is optional.
func (s *Server) assessAIHint(ctx context.Context, d *pageData, sc store.Scope, host, vuln string) {
	if !s.aiSuggest {
		return
	}
	m, err := s.store.SuggestionsScoped(ctx, sc, host)
	if err != nil {
		s.log.Warn("AI hints", "err", err)
		return
	}
	if sg := m[vuln]; sg != nil {
		v := aiViewOf(d, host, sg)
		d.AI = &v
	}
}

// hostAIHints sets the host page's list: worst severity first, then probable
// ones before questions, then CVE id; the cap applies after the sort. Findings with a current human assessment are left out (their
// assessment is shown instead).
func (s *Server) hostAIHints(ctx context.Context, d *pageData, sc store.Scope, host string) {
	if !s.aiSuggest {
		return
	}
	m, err := s.store.SuggestionsScoped(ctx, sc, host)
	if err != nil {
		s.log.Warn("AI hints", "err", err)
		return
	}
	var all []*store.Suggestion
	for _, sg := range m {
		if !sg.Context {
			all = append(all, sg)
		}
	}
	slices.SortFunc(all, func(a, b *store.Suggestion) int {
		if ra, rb := store.SeverityRank(a.Severity), store.SeverityRank(b.Severity); ra != rb {
			return ra - rb
		}
		if a.Probable != b.Probable {
			if a.Probable {
				return -1
			}
			return 1
		}
		return strings.Compare(a.VulnID, b.VulnID)
	})
	if len(all) > maxAIHostRows {
		d.AIMore, all = len(all)-maxAIHostRows, all[:maxAIHostRows]
	}
	for _, sg := range all {
		d.AIList = append(d.AIList, aiViewOf(d, host, sg))
	}
}

// SevRank is the severity's sort key: 0 is the worst.
func (v aiView) SevRank() int { return store.SeverityRank(v.S.Severity) }

// Verdict is the short label of the hint.
func (v aiView) Verdict() string {
	if v.S.Probable {
		return "probably not affected"
	}
	return "question"
}

// Summary is the one-line gist of the hint: fact keys and counts only, no AI text.
func (v aiView) Summary() string {
	if v.S.Probable {
		return "rests on the fact " + strings.Join(v.Relies, ", ")
	}
	n := len(v.S.Questions)
	if n == 1 {
		return "1 precondition needs a fact"
	}
	return strconv.Itoa(n) + " preconditions need a fact"
}
