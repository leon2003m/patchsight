package proposalnotify

// Chat confirmation of the contextual assessment (docs/ASSESSMENT.md): when an
// assessment is saved, or the system reopens one because a fact changed, was
// revoked or expired, the store queues an event (assessment_events). The same
// loop that delivers proposal events delivers these, to the same targets, with
// the same per-target backoff and the same tenant routing; only the cursor is
// separate (assessment_cursor), because the event ids are a separate sequence.
//
// The text holds only the CVE id, the host, the state, the justification, the
// actor, a short note and the link. It never carries fact values.

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"patchsight/internal/notify"
	"patchsight/internal/store"
)

// maxNoteChars is how much of the admin's note goes into the chat.
const maxNoteChars = 120

// assessmentSource is what the loop needs from the store for assessment
// events. It is optional: a Store that does not have it sends none.
type assessmentSource interface {
	AssessmentEventsAfter(ctx context.Context, after int64, limit int) ([]store.AssessmentEvent, error)
	AssessmentCursor(ctx context.Context, target string) (int64, error)
	AdvanceAssessmentCursor(ctx context.Context, target string, eventID int64) error
}

// deliverAssessments hands the assessment events after t's cursor to t. It runs
// after deliver for the same target and shares its backoff: a target that just
// failed is not tried again before its time.
func (l *Loop) deliverAssessments(ctx context.Context, t Target) bool {
	src, ok := l.Store.(assessmentSource)
	if !ok {
		return true
	}
	b := l.back[t.Name]
	if b == nil {
		b = l.loadBackoff(ctx, t.Name)
		l.back[t.Name] = b
	}
	if l.now().Before(b.next) {
		return false
	}
	cur, err := src.AssessmentCursor(ctx, t.Name)
	if err != nil {
		l.fail(ctx, b, t.Name, "read assessment cursor", err)
		return false
	}
	evs, err := src.AssessmentEventsAfter(ctx, cur, batchEvents)
	if err != nil {
		l.fail(ctx, b, t.Name, "read assessment events", err)
		return false
	}
	var hostTenant map[string]store.HostTenant
	if t.Tenant != "" && len(evs) > 0 {
		// Fail closed: without the assignment nothing goes to a tenant channel.
		if hostTenant, err = l.Store.HostTenants(ctx); err != nil {
			l.fail(ctx, b, t.Name, "read host tenants", err)
			return false
		}
	}
	advance := func(last int64) bool {
		if last == cur {
			return true
		}
		if err := src.AdvanceAssessmentCursor(ctx, t.Name, last); err != nil {
			l.fail(ctx, b, t.Name, "store assessment cursor", err)
			return false
		}
		return true
	}
	last, skipped := cur, 0
	for i := 0; i < len(evs); {
		// The events of one bulk save (one batch id) are written in one transaction
		// and are one unit: they go out as one message per target.
		j := i + 1
		if evs[i].Batch != "" {
			for j < len(evs) && evs[j].Batch == evs[i].Batch {
				j++
			}
		}
		// Only the hosts this target may see take part: tenant targets see their own
		// hosts, global targets all (an unassigned or ambiguous host goes to the
		// global targets only).
		var vis []store.AssessmentEvent
		for _, ev := range evs[i:j] {
			if t.Tenant == "" || hostTenant[ev.Host].TenantID == t.Tenant {
				vis = append(vis, ev)
			}
		}
		end := evs[j-1].EventID
		i = j
		switch {
		case len(vis) == 0:
		case l.assessmentStale(vis[0]):
			skipped++
		default:
			for _, m := range l.assessmentMessages(vis) {
				if err := t.Sender.Send(ctx, m); err != nil {
					advance(last)
					l.fail(ctx, b, t.Name, "send assessment", err)
					return false
				}
			}
		}
		last = end
	}
	if skipped > 0 {
		l.Log.Warn("assessment notify: skipped events older than max age", "target", t.Name, "count", skipped)
	}
	return advance(last)
}

func (l *Loop) assessmentStale(ev store.AssessmentEvent) bool {
	return l.age(store.ProposalNotifyEvent{TS: ev.TS}) > orDur(l.MaxAge, defaultMaxAge)
}

// maxBatchHosts and maxBatchImages bound the names a batch message lists.
const (
	maxBatchHosts  = 5
	maxBatchImages = 3
)

// assessmentMessages builds the chat messages of the events a target may see:
// one message for all "assessed" events of a bulk save, one per other event.
func (l *Loop) assessmentMessages(evs []store.AssessmentEvent) []notify.Message {
	var out []notify.Message
	var batch []store.AssessmentEvent
	for _, ev := range evs {
		if ev.Batch != "" && ev.Kind == "assessed" {
			batch = append(batch, ev)
			continue
		}
		out = append(out, l.assessmentMessage(ev))
	}
	if len(batch) > 0 {
		out = append([]notify.Message{l.batchMessage(batch)}, out...)
	}
	return out
}

// batchMessage is the one message of a bulk save. Host, image, CVE id, actor and
// note are untrusted text; notify sanitises them. The hosts and images are those
// of the visible events only.
func (l *Loop) batchMessage(evs []store.AssessmentEvent) notify.Message {
	ev := evs[0]
	var hosts, images []string
	for _, e := range evs {
		if !slices.Contains(hosts, e.Host) {
			hosts = append(hosts, e.Host)
		}
		if e.Image != "" && !slices.Contains(images, e.Image) {
			images = append(images, e.Image)
		}
	}
	m := notify.Message{
		Link:     notify.JoinLink(l.PublicURL, "/vulns/assess?cve="+url.QueryEscape(ev.VulnID)),
		Title:    fmt.Sprintf("Assessment: %s on %d host(s) is %s", ev.VulnID, len(hosts), ev.State),
		Severity: notify.SevInfo,
	}
	lines := []string{"State: " + ev.State}
	if ev.Justification != "" {
		lines = append(lines, "Justification: "+ev.Justification)
	}
	lines = append(lines, "By: "+ev.Actor)
	if n := shortNote(ev.Note); n != "" {
		lines = append(lines, "Note: "+n)
	}
	h := fmt.Sprintf("Hosts (%d): %s", len(hosts), strings.Join(hosts[:min(len(hosts), maxBatchHosts)], ", "))
	if len(hosts) > maxBatchHosts {
		h += fmt.Sprintf(" and %d more", len(hosts)-maxBatchHosts)
	}
	lines = append(lines, h)
	if len(images) > 0 {
		im := "Images: " + strings.Join(images[:min(len(images), maxBatchImages)], ", ")
		if len(images) > maxBatchImages {
			im += fmt.Sprintf(" and %d more", len(images)-maxBatchImages)
		}
		lines = append(lines, im)
	}
	m.Text = strings.Join(lines, "\n")
	return m
}

// assessmentMessage builds the chat message of one event. Host, image, CVE id,
// actor and note are untrusted text; notify sanitises them.
func (l *Loop) assessmentMessage(ev store.AssessmentEvent) notify.Message {
	where := ev.Host
	path := "/hosts/" + url.PathEscape(ev.Host) + "/assess?cve=" + url.QueryEscape(ev.VulnID)
	if ev.Image != "" {
		where += " (image " + ev.Image + ")"
		path += "&image=" + url.QueryEscape(ev.Image)
	}
	m := notify.Message{Link: notify.JoinLink(l.PublicURL, path)}
	if ev.Kind == "reopened" {
		m.Title = fmt.Sprintf("Assessment reopened: %s on %s is under investigation", ev.VulnID, where)
		m.Text = "Reason: " + ev.Reason + ". Reassess it."
		m.Severity = notify.SevMedium
		return m
	}
	m.Title = fmt.Sprintf("Assessment: %s on %s is %s", ev.VulnID, where, ev.State)
	lines := []string{"State: " + ev.State}
	if ev.Justification != "" {
		lines = append(lines, "Justification: "+ev.Justification)
	}
	lines = append(lines, "By: "+ev.Actor)
	if n := shortNote(ev.Note); n != "" {
		lines = append(lines, "Note: "+n)
	}
	m.Text = strings.Join(lines, "\n")
	m.Severity = notify.SevInfo
	return m
}

func shortNote(s string) string {
	if utf8.RuneCountInString(s) <= maxNoteChars {
		return s
	}
	return string([]rune(s)[:maxNoteChars-1]) + "…"
}
