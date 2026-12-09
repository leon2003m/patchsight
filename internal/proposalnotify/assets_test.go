package proposalnotify

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"patchsight/internal/notify"
	"patchsight/internal/store"
)

func (e *tenantEnv) assets() {
	e.t.Helper()
	row := func(id, tenant string) store.AssetRow {
		return store.AssetRow{ID: id, TenantID: tenant, Kind: "manual", Name: id, CPEPart: "a", CPEVendor: "v", CPEProduct: "p", VersionSource: "none", Owner: "o", ReviewDays: 30}
	}
	if err := e.st.SyncAssets(context.Background(), []store.AssetRow{row("fw-acme", "acme"), row("fw-beta", "beta")}); err != nil {
		e.t.Fatal(err)
	}
}

func (e *tenantEnv) findings(asset string, fs ...store.AssetFinding) {
	e.t.Helper()
	for i := range fs {
		fs[i].AssetID = asset
		if fs[i].Source == "" {
			fs[i].Source = "nvd"
		}
		if fs[i].Reason == "" {
			fs[i].Reason = "version 1.0 is inside <2.0"
		}
	}
	if err := e.st.ReplaceAssetFindings(context.Background(), asset, fs); err != nil {
		e.t.Fatal(err)
	}
}

func fnd(cve, state, sev string, kev bool) store.AssetFinding {
	return store.AssetFinding{VulnID: cve, State: state, Severity: sev, KEV: kev, FeedHash: "h"}
}

// starts the cursors at the end of the history, like a running install
func (e *tenantEnv) prime(l *Loop) {
	e.t.Helper()
	l.Tick(context.Background())
	for _, s := range []*fakeSender{e.global, e.a, e.b} {
		s.msgs = nil
	}
}

func TestAssetMessagesNewPairsOnceRoutedPerTenant(t *testing.T) {
	e := newTenantEnv(t)
	e.assets()
	l := e.loop(true, true)
	e.prime(l)
	e.findings("fw-acme", fnd("CVE-2026-1", store.AssetAffected, "HIGH", false), fnd("CVE-2026-2", store.AssetAssess, "CRITICAL", true), fnd("CVE-2026-3", store.AssetInfo, "LOW", false))
	e.findings("fw-beta", fnd("CVE-2026-4", store.AssetAssess, "UNKNOWN", true))
	l.Tick(context.Background())
	// the info finding raises nothing; each alerting pair gives one message
	var titles []string
	for _, m := range e.a.msgs {
		titles = append(titles, m.Title)
		if m.Link != "https://pw.example/assets/fw-acme" {
			t.Errorf("link: %q", m.Link)
		}
	}
	if len(e.a.msgs) != 2 || !strings.Contains(strings.Join(titles, "|"), "CVE-2026-1 is affected") || !strings.Contains(strings.Join(titles, "|"), "CVE-2026-2 is assess") {
		t.Fatalf("tenant acme: %v", titles)
	}
	if len(e.b.msgs) != 1 || !strings.Contains(e.b.msgs[0].Title, "CVE-2026-4") || strings.Contains(joined(e.b), "fw-acme") {
		t.Fatalf("tenant beta: %v", joined(e.b))
	}
	if len(e.global.msgs) != 3 {
		t.Fatalf("global target: %v", joined(e.global))
	}
	// severities: KEV is at least high, an unknown severity is medium
	for _, m := range e.global.msgs {
		switch {
		case strings.Contains(m.Title, "CVE-2026-2") && m.Severity != notify.SevCritical:
			t.Errorf("critical KEV: %s", m.Severity)
		case strings.Contains(m.Title, "CVE-2026-4") && m.Severity != notify.SevHigh:
			t.Errorf("KEV with unknown severity: %s", m.Severity)
		case strings.Contains(m.Title, "CVE-2026-1") && m.Severity != notify.SevHigh:
			t.Errorf("high: %s", m.Severity)
		}
	}
	// dedup: the same recompute, a changed entry and a flip-flopping finding send nothing more
	l.Tick(context.Background())
	e.findings("fw-acme", fnd("CVE-2026-1", store.AssetAffected, "HIGH", false), fnd("CVE-2026-2", store.AssetAssess, "CRITICAL", true))
	e.findings("fw-acme")
	e.findings("fw-acme", fnd("CVE-2026-1", store.AssetAssess, "HIGH", false), fnd("CVE-2026-2", store.AssetAffected, "CRITICAL", true))
	changed := fnd("CVE-2026-1", store.AssetAssess, "CRITICAL", true)
	changed.FeedHash = "new"
	e.findings("fw-acme", changed)
	l.Tick(context.Background())
	l.Tick(context.Background())
	if len(e.a.msgs) != 2 || len(e.b.msgs) != 1 || len(e.global.msgs) != 3 {
		t.Errorf("second message for the same pair: a=%d b=%d global=%d", len(e.a.msgs), len(e.b.msgs), len(e.global.msgs))
	}
	// a new CVE is a new pair
	e.findings("fw-acme", changed, fnd("CVE-2026-5", store.AssetAffected, "HIGH", false))
	l.Tick(context.Background())
	if len(e.a.msgs) != 3 || !strings.Contains(e.a.msgs[2].Title, "CVE-2026-5") {
		t.Errorf("new pair: %v", joined(e.a))
	}
}

func TestAssetMessagesWithoutGlobalOrTenantTargets(t *testing.T) {
	e := newTenantEnv(t)
	e.assets()
	l := e.loop(false, true)
	e.prime(l)
	e.findings("fw-acme", fnd("CVE-2026-1", store.AssetAffected, "HIGH", false))
	l.Tick(context.Background())
	if len(e.a.msgs) != 1 || len(e.b.msgs) != 0 || len(e.global.msgs) != 0 {
		t.Errorf("a=%d b=%d global=%d", len(e.a.msgs), len(e.b.msgs), len(e.global.msgs))
	}
}

func TestAssetReviewDueMessageOncePerReview(t *testing.T) {
	e := newTenantEnv(t)
	e.assets()
	l := e.loop(true, true)
	e.prime(l)
	if n, err := e.st.QueueReviewDue(context.Background()); err != nil || n != 2 {
		t.Fatalf("queued %d %v", n, err)
	}
	l.Tick(context.Background())
	l.Tick(context.Background())
	if len(e.a.msgs) != 1 || e.a.msgs[0].Title != "External asset fw-acme: review due" || !strings.Contains(e.a.msgs[0].Text, "never") || e.a.msgs[0].Severity != notify.SevLow {
		t.Fatalf("tenant acme: %+v", e.a.msgs)
	}
	if len(e.b.msgs) != 1 || len(e.global.msgs) != 2 || strings.Contains(joined(e.b), "fw-acme") {
		t.Fatalf("beta=%v global=%v", joined(e.b), joined(e.global))
	}
	// the same asset is not announced again while that review stands
	if n, _ := e.st.QueueReviewDue(context.Background()); n != 0 {
		t.Errorf("queued again: %d", n)
	}
	l.Tick(context.Background())
	if len(e.a.msgs) != 1 {
		t.Errorf("sent again: %d", len(e.a.msgs))
	}
}

func TestAssetMessagesFailingTargetRetriesWithoutLoss(t *testing.T) {
	e := newTenantEnv(t)
	e.assets()
	l := e.loop(true, false)
	e.prime(l)
	e.findings("fw-acme", fnd("CVE-2026-1", store.AssetAffected, "HIGH", false), fnd("CVE-2026-2", store.AssetAffected, "HIGH", false))
	e.global.err = errors.New("down")
	l.Tick(context.Background())
	if len(e.global.msgs) != 0 {
		t.Fatal("sent while failing")
	}
	e.global.err = nil
	e.clock = e.clock.Add(time.Hour) // past the backoff
	l.Tick(context.Background())
	if len(e.global.msgs) != 2 {
		t.Fatalf("after recovery: %d", len(e.global.msgs))
	}
	l.Tick(context.Background())
	if len(e.global.msgs) != 2 {
		t.Errorf("resent after delivery: %d", len(e.global.msgs))
	}
}

func TestAssetMessageOldEventsAreSkipped(t *testing.T) {
	e := newTenantEnv(t)
	e.assets()
	l := e.loop(true, false)
	e.prime(l)
	e.findings("fw-acme", fnd("CVE-2026-1", store.AssetAffected, "HIGH", false))
	e.clock = e.clock.Add(48 * time.Hour) // the loop was down: not announced as news
	l.Tick(context.Background())
	if len(e.global.msgs) != 0 {
		t.Errorf("an event older than the max age was sent: %d", len(e.global.msgs))
	}
}

func TestAssetSummaryOptionalAndBounded(t *testing.T) {
	e := newTenantEnv(t)
	e.assets()
	l := e.loop(true, true)
	sum := &fakeLLM{}
	l.Summarizer = sum
	e.prime(l)
	var fs []store.AssetFinding
	for _, c := range []string{"CVE-2026-1", "CVE-2026-2", "CVE-2026-3", "CVE-2026-4", "CVE-2026-5"} {
		fs = append(fs, fnd(c, store.AssetAffected, "HIGH", false))
	}
	e.findings("fw-acme", fs...)
	l.Tick(context.Background())
	// the budget bounds the LLM requests of a tick; the messages all go out, the rest without a summary
	if sum.calls != batchSummaries {
		t.Errorf("llm calls: %d, want %d", sum.calls, batchSummaries)
	}
	if len(e.global.msgs) != 5 || len(e.a.msgs) != 5 {
		t.Fatalf("messages: global=%d a=%d", len(e.global.msgs), len(e.a.msgs))
	}
	with := 0
	for _, m := range e.global.msgs {
		if strings.Contains(m.Text, "AI summary (display only, may be wrong)") {
			with++
		}
	}
	if with != batchSummaries {
		t.Errorf("%d messages with a summary, want %d", with, batchSummaries)
	}
	// the tenant target got the same text for the same event without a second LLM call
	if sum.calls != batchSummaries {
		t.Errorf("llm called again for the second target: %d", sum.calls)
	}
	// an LLM failure gives a message without a summary, not a held or lost one
	e2 := newTenantEnv(t)
	e2.assets()
	l2 := e2.loop(true, false)
	l2.Summarizer = &fakeLLM{err: errors.New("llm: boom <secret>")}
	e2.prime(l2)
	e2.findings("fw-acme", fnd("CVE-2026-1", store.AssetAffected, "HIGH", false))
	l2.Tick(context.Background())
	if len(e2.global.msgs) != 1 || strings.Contains(e2.global.msgs[0].Text, "AI summary") || strings.Contains(e2.global.msgs[0].Text, "secret") {
		t.Errorf("llm failure: %+v", e2.global.msgs)
	}
	// no summarizer: no summary text at all
	e3 := newTenantEnv(t)
	e3.assets()
	l3 := e3.loop(true, false)
	e3.prime(l3)
	e3.findings("fw-acme", fnd("CVE-2026-1", store.AssetAffected, "HIGH", false))
	l3.Tick(context.Background())
	if len(e3.global.msgs) != 1 || strings.Contains(e3.global.msgs[0].Text, "AI summary") {
		t.Errorf("no summarizer: %+v", e3.global.msgs)
	}
}

func TestAssetMessageOfConfirmedSoftwareLinksTheConfirmation(t *testing.T) {
	l := &Loop{PublicURL: "https://ps.example"}
	m := l.assetMessage(context.Background(), store.AssetEvent{Kind: "finding", AssetID: store.UnmanagedAssetID(7), VulnID: "CVE-2026-1", State: "affected"})
	if m.Link != "https://ps.example/confirmations/7" || !strings.HasPrefix(m.Title, "Confirmed software #7: CVE-2026-1") {
		t.Fatalf("link=%q title=%q", m.Link, m.Title)
	}
	m = l.assetMessage(context.Background(), store.AssetEvent{Kind: "finding", AssetID: "fw-acme", VulnID: "CVE-2026-1", State: "affected"})
	if m.Link != "https://ps.example/assets/fw-acme" || !strings.HasPrefix(m.Title, "External asset fw-acme: ") {
		t.Fatalf("link=%q title=%q", m.Link, m.Title)
	}
}
