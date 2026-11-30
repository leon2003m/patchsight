package proposalnotify

// Chat side of the local AI's precondition hints (docs/ASSESSMENT.md, part 2).
//
// A finding that is "probably not affected" (every precondition the AI extracted
// is ruled out by the host's facts, see store.Suggestion) gets one line in the
// "proposal opened" message that says so and points to the UI. The line holds
// CVE ids and fact keys only (both validated formats): never the CVE
// description and never other AI text. The hint never changes the severity of
// the message (it can only raise attention, never lower it), and nothing here
// changes anything in the store.

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"patchsight/internal/notify"
	"patchsight/internal/store"
)

// maxSuggestionCVEs is how many CVEs the chat line names.
const maxSuggestionCVEs = 3

// suggestionSource is what the loop needs from the store for the hints. It is
// optional: a Store without it sends no line.
type suggestionSource interface {
	SuggestionsScoped(ctx context.Context, sc store.Scope, host string) (map[string]*store.Suggestion, error)
}

// annotate adds one line to the "proposal opened" message m that names the
// probable findings. The severity stays as it is. Any error leaves the message
// as it is.
func (l *Loop) annotate(ctx context.Context, ev store.ProposalNotifyEvent, m *notify.Message) {
	src, ok := l.Store.(suggestionSource)
	if !l.Suggestions || !ok || ev.From != "" || ev.To != store.StateOpen {
		return
	}
	sg, err := src.SuggestionsScoped(ctx, store.AllScope, ev.Proposal.Host)
	if err != nil {
		l.Log.Warn("proposal notify: read AI hints", "proposal", ev.Proposal.ID, "err", err)
		return
	}
	facts := map[string][]string{} // CVE id -> fact keys
	var ids []string
	for _, t := range ev.Proposal.Targets {
		s := sg[t.VulnID]
		if s == nil || !s.Probable || s.Context {
			continue
		}
		if _, seen := facts[t.VulnID]; !seen {
			ids = append(ids, t.VulnID)
			facts[t.VulnID] = store.RelyKeys(s.Matched)
		}
	}
	if len(ids) == 0 {
		return
	}
	m.Text = insertBeforeSummary(m.Text, suggestionLine(ids, facts))
}

// suggestionLine is the single chat line: CVE ids and fact keys only.
func suggestionLine(ids []string, facts map[string][]string) string {
	slices.Sort(ids)
	var parts []string
	for i, id := range ids {
		if i == maxSuggestionCVEs {
			parts = append(parts, fmt.Sprintf("and %d more", len(ids)-i))
			break
		}
		parts = append(parts, id+" (fact "+strings.Join(facts[id], ", ")+")")
	}
	return "AI: probably not affected: " + strings.Join(parts, "; ") + ". Confirm in the UI."
}

// insertBeforeSummary puts line before the AI summary block, so it is not read
// as part of it.
func insertBeforeSummary(text, line string) string {
	const marker = "\n\nAI summary"
	if i := strings.Index(text, marker); i >= 0 {
		return text[:i] + "\n" + line + text[i:]
	}
	return strings.TrimSpace(text + "\n" + line)
}
