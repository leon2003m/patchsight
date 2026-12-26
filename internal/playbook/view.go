package playbook

import (
	"fmt"
	"time"
)

// ViewEntry is one template as the proposal page shows it. Every field is
// config data, a number, or a playbook path that passed validation.
type ViewEntry struct {
	Name     string
	ID       int
	Playbook string
	Actual   string // Mismatch: what the template runs instead
	Link     string // "" = none
}

// View is an Advice prepared for the page; the HTML template picks the text by
// Kind and Mitigation, so no sentence is built from untrusted data.
type View struct {
	Kind       Kind
	Mitigation bool // the no-fix table (mitigation options), not the proposal
	Entries    []ViewEntry
	// Age is "4 min ago" for the last successful check ("" = never).
	Age string
	// Err is the fixed reason the last check failed ("" = it did not).
	Err string
	// Repo: the answer comes from the playbook files of the Git repository (no Semaphore).
	Repo bool
}

// NewView prepares an Advice for display at time now.
func NewView(a Advice, now time.Time, mitigation bool) View {
	v := View{Kind: a.Kind, Mitigation: mitigation, Err: a.Snap.Err, Repo: a.Snap.Repo}
	if !a.Snap.LastOK.IsZero() {
		v.Age = Age(now, a.Snap.LastOK)
	}
	for _, r := range a.Results {
		v.Entries = append(v.Entries, ViewEntry{Name: r.Name, ID: r.TemplateID, Playbook: r.Playbook,
			Actual: r.Actual, Link: a.Links[r.Name]})
	}
	return v
}

// Age renders how long ago t was.
func Age(now, t time.Time) string {
	d := now.Sub(t)
	switch {
	case d < time.Minute:
		return "less than a minute ago"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d/time.Minute))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h ago", int(d/time.Hour))
	}
	return fmt.Sprintf("%d d ago", int(d/(24*time.Hour)))
}

// ChatLine is the one extra line of a proposal notification.
func (a Advice) ChatLine() string {
	if a.Snap.Repo {
		switch a.Kind {
		case Fits:
			return "Git repository: playbook " + a.Results[0].Playbook + " exists"
		case Unchecked:
			return "Git repository: playbook not checked"
		default:
			// no fitting playbook: the line below
		}
		return "Git repository: no fitting playbook"
	}
	switch a.Kind {
	case Fits:
		return "Semaphore: template " + a.Results[0].Name + " fits"
	case Unchecked:
		return "Semaphore: playbook not checked"
	default:
		// no fitting playbook: the line below
	}
	return "Semaphore: no fitting playbook"
}
