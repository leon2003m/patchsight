package proposalnotify

// Chat messages of the external assets (docs/EXTERNAL-ASSETS.md): one message
// for every new affected or assess asset-CVE pair, and one for every asset
// whose review fell due. The store queues the events (asset_events) once per
// pair (asset_notified), so a recompute, a changed feed entry or a returning
// finding never sends a second message for the same pair. The same loop that
// delivers proposal events delivers these, to the same targets, with the same
// per-target backoff; only the cursor is separate (asset_cursor).
//
// Routing: a tenant target gets the events of assets of its tenant, a global
// target gets all, as for hosts. The link is /assets/{id}, validated by the
// same link policy as every other message. An AI summary is added only when the
// summarizer is configured and answers within the bound; a missing summary
// never holds a message back.

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"patchsight/internal/llm"
	"patchsight/internal/notify"
	"patchsight/internal/store"
)

// assetSource is what the loop needs from the store for asset events. It is
// optional: a Store that does not have it sends none.
type assetSource interface {
	AssetEventsAfter(ctx context.Context, after int64, limit int) ([]store.AssetEvent, error)
	AssetCursor(ctx context.Context, target string) (int64, error)
	AdvanceAssetCursor(ctx context.Context, target string, eventID int64) error
}

// deliverAssets hands the asset events after t's cursor to t. It shares the
// target's backoff with the other streams.
func (l *Loop) deliverAssets(ctx context.Context, t Target) bool {
	src, ok := l.Store.(assetSource)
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
	cur, err := src.AssetCursor(ctx, t.Name)
	if err != nil {
		l.fail(ctx, b, t.Name, "read asset cursor", err)
		return false
	}
	evs, err := src.AssetEventsAfter(ctx, cur, batchEvents)
	if err != nil {
		l.fail(ctx, b, t.Name, "read asset events", err)
		return false
	}
	advance := func(last int64) bool {
		return l.advanceWith(ctx, b, t.Name, "store asset cursor", src.AdvanceAssetCursor, cur, last)
	}
	last, skipped := cur, 0
	for _, ev := range evs {
		switch {
		case t.Tenant != "" && ev.TenantID != t.Tenant:
			// another tenant's asset
		case l.age(store.ProposalNotifyEvent{TS: ev.TS}) > orDur(l.MaxAge, defaultMaxAge):
			skipped++
		default:
			if err := t.Sender.Send(ctx, l.assetMessage(ctx, ev)); err != nil {
				advance(last)
				// The error names targets, never webhook URLs or tokens.
				l.fail(ctx, b, t.Name, "send asset message", err)
				return false
			}
		}
		last = ev.EventID
	}
	if skipped > 0 {
		l.Log.Warn("asset notify: skipped events older than max age", "target", t.Name, "count", skipped)
	}
	return advance(last)
}

// assetMessage builds the chat message of one event. The asset id, CVE id and
// reason are our own or untrusted feed text; notify sanitises them.
func (l *Loop) assetMessage(ctx context.Context, ev store.AssetEvent) notify.Message {
	m := notify.Message{Link: notify.JoinLink(l.PublicURL, "/assets/"+url.PathEscape(ev.AssetID))}
	label := "External asset " + ev.AssetID
	if store.IsUnmanagedAsset(ev.AssetID) {
		// A confirmed unmanaged entry: its page is the confirmation, not the asset
		// page (that one exists only with an assets file).
		n := strings.TrimPrefix(ev.AssetID, "unmanaged:")
		m.Link = notify.JoinLink(l.PublicURL, "/confirmations/"+url.PathEscape(n))
		label = "Confirmed software #" + n
	}
	if store.IsFirmwareAsset(ev.AssetID) {
		// A firmware component model: its page is the firmware matching page.
		m.Link = notify.JoinLink(l.PublicURL, "/firmware/matching")
		label = "Firmware " + strings.TrimPrefix(ev.AssetID, "firmware:")
	}
	if store.IsModuleAsset(ev.AssetID) {
		// A detected program: one product and version on many hosts, so no single module page. The CVE page
		// lists them; an event without a CVE opens the list of software modules.
		m.Link = notify.JoinLink(l.PublicURL, "/modules")
		if ev.VulnID != "" {
			m.Link = notify.JoinLink(l.PublicURL, "/cves/"+url.PathEscape(ev.VulnID))
		}
		label = "Software module " + strings.TrimPrefix(ev.AssetID, "swmod:")
	}
	if ev.Kind == "review_due" {
		last := "never"
		if ev.Reason != "" {
			last = ev.Reason
		}
		m.Title = label + ": review due"
		m.Text = "Last review: " + last + ". Review the asset in the UI."
		m.Severity = notify.SevLow
		return m
	}
	m.Title = fmt.Sprintf("%s: %s is %s", label, ev.VulnID, ev.State)
	head := fmt.Sprintf("State: %s, severity %s", ev.State, ev.Severity)
	if ev.KEV {
		head += ", in the KEV catalogue"
	}
	lines := []string{head}
	if ev.Reason != "" {
		lines = append(lines, "Why: "+ev.Reason)
	}
	if sum := l.assetSummary(ctx, ev); sum != "" {
		lines = append(lines, "", "AI summary (display only, may be wrong):", quoteAILines(sum))
	}
	m.Text = strings.Join(lines, "\n")
	m.Severity = assetSeverity(ev)
	return m
}

// assetSeverity is the severity of the message: the CVE's own, at least high
// for a KEV listing, and medium when the severity is unknown.
func assetSeverity(ev store.AssetEvent) notify.Severity {
	s := map[string]notify.Severity{"CRITICAL": notify.SevCritical, "HIGH": notify.SevHigh, "MEDIUM": notify.SevMedium, "LOW": notify.SevLow}[strings.ToUpper(ev.Severity)]
	if s == "" {
		s = notify.SevMedium
	}
	if ev.KEV && sevRank(string(s)) < sevRank("HIGH") {
		s = notify.SevHigh
	}
	return s
}

// assetSummary asks the summarizer for a short text about the finding, at most
// batchSummaries times per tick. Any failure, a disabled summarizer or an
// exhausted budget gives "" and the message goes out without it. The answer is
// kept for the other targets of the same event.
func (l *Loop) assetSummary(ctx context.Context, ev store.AssetEvent) string {
	if l.Summarizer == nil {
		return ""
	}
	if s, ok := l.assetSum[ev.EventID]; ok {
		return s
	}
	if l.assetBudget <= 0 || ctx.Err() != nil {
		return "" // deferred: not cached, a later tick may ask again for another target
	}
	l.assetBudget--
	cctx, cancel := context.WithTimeout(ctx, orDur(l.SummaryTimeout, time.Minute))
	defer cancel()
	sum, err := l.Summarizer.Summarize(cctx, "external asset "+ev.AssetID, "", []llm.Finding{{
		Pkg: ev.AssetID, VulnID: ev.VulnID, Severity: ev.Severity, Title: ev.Reason}})
	if errors.Is(err, llm.ErrOffline) {
		return "" // AI offline: not cached, like deferred
	}
	text := ""
	if err != nil {
		// No error text: it may stem from the endpoint's answer.
		l.Log.Warn("asset notify: no AI summary", "asset", ev.AssetID)
	} else {
		text = summaryText(sum)
	}
	if len(l.assetSum) > 256 {
		clear(l.assetSum)
	}
	l.assetSum[ev.EventID] = text
	return text
}
