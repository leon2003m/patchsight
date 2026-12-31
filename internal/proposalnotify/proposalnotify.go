// Package proposalnotify connects fix proposals with the optional local AI
// summary (internal/llm) and the chat notifications (internal/notify).
//
// One background loop does two things per tick:
//
//  1. AI summary: open proposals without a summary for their current targets
//     (none yet, or written for an older target set) get a display-only
//     summary of their host's findings. An error or a disabled LLM simply
//     means no summary. The summary never changes state, targets or anything
//     else.
//  2. Notifications: for every target (Rocket.Chat, Matrix) the loop reads
//     proposal_events after that target's cursor (table notify_cursor) and
//     sends one message for each relevant event: a newly opened proposal,
//     verified_fixed, still_vulnerable, failed and rescan_stale. Each message
//     carries only the link /proposals/{id}; notifications never approve
//     anything.
//
// Delivery semantics: AT-LEAST-ONCE per target. The cursor is stored after a
// message was accepted, so a crash between sending and storing resends that one
// message after the restart; in normal operation nothing is sent twice.
// Cursors are per target, so a down target is retried (with exponential
// backoff, no hot loop) without resending to the healthy ones and without
// blocking them. The backoff (failures, next attempt) is stored too
// (notify_backoff), so a restart neither bursts against a down target nor
// starts the ladder over. A new target starts at the current end of the history, and
// events older than MaxAge are skipped, so enabling notifications later never
// floods the channel.
package proposalnotify

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"patchsight/internal/llm"
	"patchsight/internal/notify"
	"patchsight/internal/playbook"
	"patchsight/internal/proprank"
	"patchsight/internal/store"
)

// Tunables of one tick (the work per tick is bounded by them).
const (
	defaultInterval = 15 * time.Second
	defaultMaxAge   = 24 * time.Hour
	batchEvents     = 20  // events handed to one target per tick
	batchSummaries  = 3   // LLM requests per tick
	maxSummarySkip  = 200 // retry-blocked rows excluded in SQL
	summaryRetry    = 5 * time.Minute
	backoffBase     = 30 * time.Second
	backoffMax      = 15 * time.Minute
	findingsLimit   = 200
	maxTargetLines  = 5
)

// Store is the part of store.Store the loop needs.
type Store interface {
	OpenProposalsWithoutSummarySkip(ctx context.Context, limit int, skip []store.ProposalKey) ([]store.Proposal, error)
	SetProposalAISummary(ctx context.Context, id int64, targetHash, text string) error
	ListFindings(ctx context.Context, host, severity string, limit int) ([]store.Finding, int, error)
	GetScanState(ctx context.Context, host string) (store.ScanState, bool, error)
	NotifyCursor(ctx context.Context, target string) (int64, error)
	AdvanceNotifyCursor(ctx context.Context, target string, eventID int64) error
	ProposalEventsAfter(ctx context.Context, after int64, limit int) ([]store.ProposalNotifyEvent, error)
	NotifyBackoff(ctx context.Context, target string) (fails int, next time.Time, err error)
	SetNotifyBackoff(ctx context.Context, target string, fails int, next time.Time) error
	ClearNotifyBackoff(ctx context.Context, target string) error
	HostTenants(ctx context.Context) (map[string]store.HostTenant, error)
}

// PlaybookAdvisor is *playbook.Checker.
type PlaybookAdvisor interface {
	Advise(fixes ...string) playbook.Advice
}

// Sender delivers one message (notify.Fanout satisfies it).
type Sender interface {
	Send(ctx context.Context, m notify.Message) error
}

// Summarizer is *llm.Summarizer.
type Summarizer interface {
	Summarize(ctx context.Context, host, dbVersion string, fs []llm.Finding) (*llm.Summary, error)
}

// Target is one notification channel with its own cursor and backoff.
//
// Tenant "" marks a global (operator) target: it gets every event, as before
// tenants existed. A target with a Tenant gets only the events of proposals
// whose host currently belongs to that tenant. A host without a tenant
// (unassigned or ambiguous) or one that cannot be looked up goes to the global
// targets only, so a tenant's channel never sees another tenant's host.
type Target struct {
	Name   string // stable key of the cursor, e.g. "matrix" or "rocketchat:acme"
	Sender Sender
	Tenant string // "" = global
}

// Loop is the background worker. Targets may be empty (summaries only) and
// Summarizer may be nil (notifications only); with both unset Run does
// nothing, but the caller should not start it at all.
type Loop struct {
	Store      Store
	Targets    []Target
	Summarizer Summarizer
	PublicURL  string
	Log        *slog.Logger
	// Playbook adds one line to the "proposal opened" message: whether a
	// reviewed Semaphore playbook fits (nil = no line).
	Playbook PlaybookAdvisor
	// Suggestions turns on the AI hints in the "proposal opened" message (see
	// suggest.go). Off: the message is exactly what it was before part 2.
	Suggestions bool

	Interval       time.Duration    // tick; 0 = 15s
	SummaryTimeout time.Duration    // bound for one LLM request and the wait for it; 0 = 60s
	MaxAge         time.Duration    // older events are skipped, not announced; 0 = 24h
	Now            func() time.Time // for tests

	back     map[string]*backoff
	sumRetry map[sumKey]time.Time // proposal and target set -> no new LLM attempt before

	// External asset messages (assets.go): the summary per event ("" = none)
	// and the LLM requests left in this tick.
	assetSum    map[int64]string
	assetBudget int
}

// sumKey identifies a summary request: new targets of the same proposal are a
// new request that must not wait for the retry window of the old one.
type sumKey struct {
	id   int64
	hash string
}

type backoff struct {
	fails int
	next  time.Time
}

func (l *Loop) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

func orDur(d, def time.Duration) time.Duration {
	if d <= 0 {
		return def
	}
	return d
}

// Run ticks until ctx is done.
func (l *Loop) Run(ctx context.Context) {
	t := time.NewTimer(0)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		l.Tick(ctx)
		t.Reset(orDur(l.Interval, defaultInterval))
	}
}

// Tick does one bounded round of work.
func (l *Loop) Tick(ctx context.Context) {
	if l.back == nil {
		l.back, l.sumRetry = map[string]*backoff{}, map[sumKey]time.Time{}
	}
	if l.assetSum == nil {
		l.assetSum = map[int64]string{}
	}
	l.assetBudget = batchSummaries
	l.summarize(ctx)
	for _, t := range l.Targets {
		if ctx.Err() != nil {
			return
		}
		ok := l.deliver(ctx, t)
		okAssess := l.deliverAssessments(ctx, t)
		okAssets := l.deliverAssets(ctx, t)
		if okAssess && okAssets && ok {
			// One shared backoff per target: reset it only after every stream succeeded.
			l.recovered(ctx, l.back[t.Name], t.Name)
		}
	}
}

// --- AI summary ---

func (l *Loop) summarize(ctx context.Context) {
	if l.Summarizer == nil {
		return
	}
	var skip []store.ProposalKey
	for k, until := range l.sumRetry {
		if !l.now().Before(until) {
			delete(l.sumRetry, k)
		} else if len(skip) < maxSummarySkip {
			skip = append(skip, store.ProposalKey{ID: k.id, TargetHash: k.hash})
		}
	}
	// Retry-blocked rows are left out in SQL: they must not fill the window.
	ps, err := l.Store.OpenProposalsWithoutSummarySkip(ctx, batchSummaries*2, skip)
	if err != nil {
		l.Log.Error("proposal notify: list proposals without summary", "err", err)
		return
	}
	done := 0
	for _, p := range ps {
		if done == batchSummaries || ctx.Err() != nil {
			return
		}
		if until, ok := l.sumRetry[sumKey{p.ID, p.TargetHash}]; ok && l.now().Before(until) {
			continue
		}
		done++
		l.summarizeOne(ctx, p)
	}
}

func (l *Loop) summarizeOne(ctx context.Context, p store.Proposal) {
	l.sumRetry[sumKey{p.ID, p.TargetHash}] = l.now().Add(summaryRetry) // set first: success or failure, no retry storm
	fs, _, err := l.Store.ListFindings(ctx, p.Host, "", findingsLimit)
	if err != nil || len(fs) == 0 {
		return
	}
	var dbVersion string
	if st, ok, err := l.Store.GetScanState(ctx, p.Host); err == nil && ok {
		dbVersion = st.DBVersion
	}
	cctx, cancel := context.WithTimeout(ctx, orDur(l.SummaryTimeout, time.Minute))
	defer cancel()
	sum, err := l.Summarizer.Summarize(cctx, p.Host, dbVersion, toLLM(fs))
	if errors.Is(err, llm.ErrDeferred) || errors.Is(err, llm.ErrOffline) {
		return // budget, quiet hours or AI offline: no summary now; sumRetry (set above) spaces the next try
	}
	if err != nil {
		// No error text: it may stem from the endpoint's answer.
		l.Log.Warn("proposal notify: no AI summary", "proposal", p.ID)
		return
	}
	err = l.Store.SetProposalAISummary(ctx, p.ID, p.TargetHash, summaryText(sum))
	if errors.Is(err, store.ErrSummaryStale) {
		// The targets changed while the LLM was working: the text describes the
		// old set and is dropped; the next tick asks again for the new one.
		l.Log.Info("proposal notify: targets changed, summary dropped", "proposal", p.ID)
		return
	}
	if err != nil {
		l.Log.Error("proposal notify: store AI summary", "proposal", p.ID, "err", err)
	}
}

func toLLM(fs []store.Finding) []llm.Finding {
	out := make([]llm.Finding, len(fs))
	for i, f := range fs {
		out[i] = llm.Finding{Pkg: f.Pkg, Installed: f.Installed, VulnID: f.VulnID,
			Severity: f.Severity, FixedVersion: f.FixedVersion, Title: f.Title}
	}
	return out
}

func summaryText(s *llm.Summary) string {
	var b strings.Builder
	b.WriteString(s.Summary)
	for _, n := range s.RiskNotes {
		b.WriteString("\n- " + n)
	}
	return b.String()
}

// --- delivery ---

// deliver sends the target's pending proposal events. It reports whether the round
// ended without a failure or hold; the caller resets the backoff only when every
// stream of the round did.
func (l *Loop) deliver(ctx context.Context, t Target) bool {
	b := l.back[t.Name]
	if b == nil {
		b = l.loadBackoff(ctx, t.Name)
		l.back[t.Name] = b
	}
	if l.now().Before(b.next) {
		return false
	}
	cur, err := l.Store.NotifyCursor(ctx, t.Name)
	if err != nil {
		l.fail(ctx, b, t.Name, "read cursor", err)
		return false
	}
	evs, err := l.Store.ProposalEventsAfter(ctx, cur, batchEvents)
	if err != nil {
		l.fail(ctx, b, t.Name, "read events", err)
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
	last, skipped := cur, 0
	for _, ev := range evs {
		msg, relevant := l.message(ctx, ev)
		switch {
		case !relevant:
		case t.Tenant != "" && hostTenant[ev.Proposal.Host].TenantID != t.Tenant:
			// another tenant's host, or an unassigned/ambiguous/unknown one
		case l.stale(ev):
			skipped++
		case l.waitForSummary(ev):
			l.advance(ctx, b, t.Name, cur, last) // hold this event for a later tick
			return false
		default:
			l.annotate(ctx, ev, &msg)
			if err := t.Sender.Send(ctx, msg); err != nil {
				l.advance(ctx, b, t.Name, cur, last)
				// The error names targets, never webhook URLs or tokens.
				l.fail(ctx, b, t.Name, "send", err)
				return false
			}
		}
		last = ev.EventID
	}
	if skipped > 0 {
		l.Log.Warn("proposal notify: skipped events older than max age", "target", t.Name, "count", skipped)
	}
	return l.advance(ctx, b, t.Name, cur, last)
}

// loadBackoff reads the retry state that survived a restart. If it cannot be
// read the target starts without backoff (the cursor read that follows would
// fail the same way and back off by itself).
func (l *Loop) loadBackoff(ctx context.Context, name string) *backoff {
	fails, next, err := l.Store.NotifyBackoff(ctx, name)
	if err != nil {
		l.Log.Warn("proposal notify: read backoff", "target", name, "err", err)
		return &backoff{}
	}
	return &backoff{fails: fails, next: next}
}

// recovered resets the retry state after a round without a failure.
func (l *Loop) recovered(ctx context.Context, b *backoff, name string) {
	if b.fails == 0 {
		return
	}
	b.fails, b.next = 0, time.Time{}
	if err := l.Store.ClearNotifyBackoff(ctx, name); err != nil {
		l.Log.Warn("proposal notify: clear backoff", "target", name, "err", err)
	}
}

// advance stores the cursor if it moved; on a store error it backs off (the
// next tick resends at most the events since the last stored cursor).
func (l *Loop) advance(ctx context.Context, b *backoff, name string, cur, last int64) bool {
	return l.advanceWith(ctx, b, name, "store cursor", l.Store.AdvanceNotifyCursor, cur, last)
}

// advanceWith is advance for a stream with its own cursor store call; what names the failed step.
func (l *Loop) advanceWith(ctx context.Context, b *backoff, name, what string, store func(context.Context, string, int64) error, cur, last int64) bool {
	if last == cur {
		return true
	}
	if err := store(ctx, name, last); err != nil {
		l.fail(ctx, b, name, what, err)
		return false
	}
	return true
}

func (l *Loop) fail(ctx context.Context, b *backoff, name, what string, err error) {
	b.fails++
	d := backoffBase << min(b.fails-1, 10)
	if d > backoffMax {
		d = backoffMax
	}
	b.next = l.now().Add(d)
	// Persisted so a restart neither retries early nor starts the ladder over.
	if serr := l.Store.SetNotifyBackoff(ctx, name, b.fails, b.next); serr != nil {
		l.Log.Warn("proposal notify: store backoff", "target", name, "err", serr)
	}
	l.Log.Warn("proposal notify: will retry", "target", name, "step", what, "retry_in", d.String(), "err", err)
}

func (l *Loop) age(ev store.ProposalNotifyEvent) time.Duration {
	ts, err := time.Parse(time.RFC3339Nano, ev.TS)
	if err != nil {
		return 0
	}
	return l.now().Sub(ts)
}

func (l *Loop) stale(ev store.ProposalNotifyEvent) bool {
	return l.age(ev) > orDur(l.MaxAge, defaultMaxAge)
}

// waitForSummary holds a "newly open" event for a bounded time while the AI
// summary is still expected (no LLM attempt made yet). After one attempt, or
// after the bound, the message goes out without it.
func (l *Loop) waitForSummary(ev store.ProposalNotifyEvent) bool {
	if l.Summarizer == nil || ev.Proposal.AISummary != "" || ev.Proposal.State != store.StateOpen || ev.To != store.StateOpen {
		return false
	}
	if _, tried := l.sumRetry[sumKey{ev.Proposal.ID, ev.Proposal.TargetHash}]; tried {
		return false
	}
	return l.age(ev) < orDur(l.SummaryTimeout, time.Minute)+orDur(l.Interval, defaultInterval)
}

// --- messages ---

// message builds the notification for an event; ok=false if the event is not
// worth one. Title and Text carry untrusted text and are sanitised by notify.
func (l *Loop) message(ctx context.Context, ev store.ProposalNotifyEvent) (notify.Message, bool) {
	p := ev.Proposal
	link := notify.JoinLink(l.PublicURL, p.Path())
	m := notify.Message{Link: link, Text: ev.Detail}
	switch {
	case ev.From == "" && ev.To == store.StateOpen:
		m.Title = fmt.Sprintf("Fix proposal #%d for %s: %d fixable CVE/package pairs", p.ID, p.Host, len(p.Targets))
		line := ""
		if l.Playbook != nil {
			line = l.Playbook.Advise(p.Template).ChatLine()
		}
		fd := proprank.FixDataOf(ctx, l.Store, []store.Proposal{p})
		m.Text, m.Severity = openText(p, line, fd), topSeverity(p.Targets)
		if noEffectOnlyTop(p, fd) {
			m.Text += "\n\nSeverity from kernel packages that have no effect inside the container (they are patched on the host)."
		}
	case ev.To == store.StateVerifiedFixed:
		m.Title, m.Severity = fmt.Sprintf("Fix verified on %s (proposal #%d)", p.Host, p.ID), notify.SevInfo
	case ev.To == store.StateStillVulnerable:
		m.Title, m.Severity = fmt.Sprintf("Still vulnerable on %s after the fix (proposal #%d)", p.Host, p.ID), notify.SevHigh
	case ev.To == store.StateFailed:
		m.Title, m.Severity = fmt.Sprintf("Fix failed on %s (proposal #%d)", p.Host, p.ID), notify.SevHigh
	case ev.To == store.StateRescanStale:
		m.Title, m.Severity = fmt.Sprintf("No re-scan after the fix on %s (proposal #%d)", p.Host, p.ID), notify.SevMedium
	default:
		return m, false
	}
	return m, true
}

func openText(p store.Proposal, playbookLine string, fd proprank.FixData) string {
	var b strings.Builder
	if sum := fd.Summary(p); sum != "" {
		b.WriteString("Fix: " + sum + "\n")
	}
	// Worst first, so the CVEs behind the severity tag are the ones shown.
	ts := slices.Clone(p.Targets)
	slices.SortStableFunc(ts, func(a, b store.ProposalTarget) int { return sevRank(b.Severity) - sevRank(a.Severity) })
	for i, t := range ts {
		if i == maxTargetLines {
			fmt.Fprintf(&b, "... and %d more\n", len(p.Targets)-i)
			break
		}
		fmt.Fprintf(&b, "%s %s %s -> %s (%s)\n", t.VulnID, t.Pkg, t.Installed, t.FixedVersion, t.Severity)
	}
	if playbookLine != "" {
		b.WriteString(playbookLine + "\n")
	}
	if p.AISummary != "" {
		b.WriteString("\nAI summary (display only, may be wrong):\n" + quoteAILines(p.AISummary))
	}
	return strings.TrimSpace(b.String())
}

// noEffectOnlyTop reports whether the top severity of p comes only from kernel
// targets of a container host, which have no effect inside the container. The
// severity is kept (a false alarm beats a missed vulnerability); the message
// says where it comes from.
func noEffectOnlyTop(p store.Proposal, fd proprank.FixData) bool {
	o, ok := fd[p.Host]
	if !ok || o.Container == "" {
		return false
	}
	top, other := 0, 0
	for _, t := range p.Targets {
		r := sevRank(t.Severity)
		if store.IsContainerNoEffectPackage(t.Pkg) {
			top = max(top, r)
		} else {
			other = max(other, r)
		}
	}
	return top > 0 && top > other
}

func sevRank(s string) int {
	return map[string]int{"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}[strings.ToUpper(s)]
}

func topSeverity(ts []store.ProposalTarget) notify.Severity {
	sev := []notify.Severity{notify.SevInfo, notify.SevLow, notify.SevMedium, notify.SevHigh, notify.SevCritical}
	best := 0
	for _, t := range ts {
		best = max(best, sevRank(t.Severity))
	}
	return sev[best]
}

// quoteAILines prefixes every line of the AI text with "| ", so no line of it
// reads as a statement of PatchSight itself.
func quoteAILines(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = "| " + l
	}
	return strings.Join(lines, "\n")
}
