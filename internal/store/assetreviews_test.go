package store

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func reviewStore(t *testing.T) (*Store, *time.Time) {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "r.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	clock := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return clock }
	row := func(id, tenant string, days int) AssetRow {
		return AssetRow{ID: id, TenantID: tenant, Kind: "manual", Name: id, CPEPart: "a", CPEVendor: "v", CPEProduct: "p", VersionSource: "none", Owner: "o", ReviewDays: days}
	}
	if err := s.SyncAssets(context.Background(), []AssetRow{row("a", "t1", 30), row("b", "t2", 30)}); err != nil {
		t.Fatal(err)
	}
	return s, &clock
}

func finding(asset, cve, state, hash string) AssetFinding {
	return AssetFinding{AssetID: asset, VulnID: cve, Source: "nvd", State: state, Severity: "HIGH", Reason: "r", FeedHash: hash}
}

func TestAssetReviewValidationScopeAndAudit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, _ := reviewStore(t)
	if err := s.ReplaceAssetFindings(ctx, "a", []AssetFinding{finding("a", "CVE-1", AssetAffected, "h1")}); err != nil {
		t.Fatal(err)
	}
	t1 := TenantScope("t1")
	for name, in := range map[string]AssetReviewInput{
		"no note":          {AssetID: "a", VulnID: "CVE-1", Verdict: ReviewNotAffected},
		"blank note":       {AssetID: "a", VulnID: "CVE-1", Verdict: ReviewNotAffected, Note: "  "},
		"ack on a CVE":     {AssetID: "a", VulnID: "CVE-1", Verdict: ReviewAck, Note: "x"},
		"verdict on asset": {AssetID: "a", Verdict: ReviewNotAffected, Note: "x"},
		"unknown verdict":  {AssetID: "a", VulnID: "CVE-1", Verdict: "fine", Note: "x"},
		"not a finding":    {AssetID: "a", VulnID: "CVE-NOPE", Verdict: ReviewMitigated, Note: "x"},
		"too long":         {AssetID: "a", VulnID: "CVE-1", Verdict: ReviewMitigated, Note: strings.Repeat("x", MaxReviewNote+1)},
	} {
		if _, err := s.AssetReviewScoped(ctx, t1, "u", in); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
	// another tenant's asset, an empty scope and a missing asset look the same
	for name, sc := range map[string]Scope{"other tenant": TenantScope("t2"), "empty": {}} {
		_, err := s.AssetReviewScoped(ctx, sc, "u", AssetReviewInput{AssetID: "a", VulnID: "CVE-1", Verdict: ReviewMitigated, Note: "x"})
		if !errors.Is(err, ErrAssetNotVisible) {
			t.Errorf("%s: %v, want ErrAssetNotVisible", name, err)
		}
	}
	if _, err := s.AssetReviewScoped(ctx, AllScope, "u", AssetReviewInput{AssetID: "zz", Verdict: ReviewAck, Note: "x"}); !errors.Is(err, ErrAssetNotVisible) {
		t.Errorf("missing asset: %v", err)
	}
	if rs, _ := s.LatestAssetReviewsScoped(ctx, AllScope); len(rs) != 0 {
		t.Fatalf("a refused review was stored: %+v", rs)
	}
	r, err := s.AssetReviewScoped(ctx, t1, "ann@x", AssetReviewInput{AssetID: "a", VulnID: "CVE-1", Verdict: ReviewNotAffected, Note: " not exposed "})
	if err != nil || r.Note != "not exposed" || r.FeedHash == "" || r.User != "ann@x" {
		t.Fatalf("review: %+v %v", r, err)
	}
	es, _ := s.AuditList(ctx, 5)
	if len(es) != 1 || es[0].Action != "asset_review" || es[0].Target != "asset:a" || !strings.Contains(es[0].Params, "tenant=t1") ||
		!strings.Contains(es[0].Params, "vuln=CVE-1") || es[0].Actor != "ann@x" {
		t.Fatalf("audit: %+v", es)
	}
	if err := s.Verify(ctx); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestAssetReviewsAreAppendOnlyLatestWins(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, clock := reviewStore(t)
	_ = s.ReplaceAssetFindings(ctx, "a", []AssetFinding{finding("a", "CVE-1", AssetAffected, "h1")})
	_ = s.ReplaceAssetFindings(ctx, "b", []AssetFinding{finding("b", "CVE-1", AssetAffected, "h1")})
	add := func(asset, cve, verdict string) {
		t.Helper()
		*clock = clock.Add(time.Minute)
		if _, err := s.AssetReviewScoped(ctx, AllScope, "u", AssetReviewInput{AssetID: asset, VulnID: cve, Verdict: verdict, Note: "n"}); err != nil {
			t.Fatal(err)
		}
	}
	add("a", "CVE-1", ReviewNotAffected)
	add("a", "CVE-1", ReviewAffected)
	add("b", "CVE-1", ReviewMitigated)
	add("a", "", ReviewAck)
	latest, err := s.LatestAssetReviewsScoped(ctx, TenantScope("t1"))
	if err != nil || len(latest) != 2 {
		t.Fatalf("latest: %+v %v", latest, err)
	}
	got := map[string]string{}
	for _, r := range latest {
		got[r.AssetID+"/"+r.VulnID] = r.Verdict
	}
	if got["a/CVE-1"] != ReviewAffected || got["a/"] != ReviewAck || len(got) != 2 {
		t.Errorf("latest per (asset, vuln): %v", got)
	}
	if h, _ := s.AssetReviewHistoryScoped(ctx, TenantScope("t1"), "a", 10); len(h) != 3 || h[0].Verdict != ReviewAck {
		t.Errorf("history: %+v", h)
	}
	if h, _ := s.AssetReviewHistoryScoped(ctx, TenantScope("t1"), "b", 10); len(h) != 0 {
		t.Errorf("history of another tenant's asset: %+v", h)
	}
	// append-only: the database itself refuses rewrites
	if _, err := s.db.Exec(`UPDATE asset_reviews SET verdict='ack'`); err == nil {
		t.Error("update accepted")
	}
	if _, err := s.db.Exec(`DELETE FROM asset_reviews`); err == nil {
		t.Error("delete accepted")
	}
	// a removed asset keeps its reviews, and they stay out of every scope
	if err := s.SyncAssets(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if n := tableRows(t, s, "asset_reviews"); n != 4 {
		t.Errorf("reviews after the asset left the config: %d", n)
	}
	if rs, _ := s.LatestAssetReviewsScoped(ctx, AllScope); len(rs) != 0 {
		t.Errorf("reviews of a removed asset listed: %+v", rs)
	}
}

func TestAssetFindingEventsOncePerPair(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, clock := reviewStore(t)
	events := func() []AssetEvent {
		es, err := s.AssetEventsAfter(ctx, 0, 100)
		if err != nil {
			t.Fatal(err)
		}
		return es
	}
	fs := []AssetFinding{finding("a", "CVE-1", AssetAffected, "h"), finding("a", "CVE-2", AssetAssess, "h"), finding("a", "CVE-3", AssetInfo, "h")}
	for i := 0; i < 3; i++ { // recompute after recompute
		if err := s.ReplaceAssetFindings(ctx, "a", fs); err != nil {
			t.Fatal(err)
		}
	}
	es := events()
	if len(es) != 2 || es[0].VulnID != "CVE-1" || es[1].VulnID != "CVE-2" || es[0].TenantID != "t1" || es[0].Kind != "finding" {
		t.Fatalf("events: %+v", es)
	}
	// info -> assess is a new alerting pair; affected -> assess is not new
	fs = []AssetFinding{finding("a", "CVE-1", AssetAssess, "h"), finding("a", "CVE-2", AssetAssess, "h"), finding("a", "CVE-3", AssetAssess, "h")}
	_ = s.ReplaceAssetFindings(ctx, "a", fs)
	if es := events(); len(es) != 3 || es[2].VulnID != "CVE-3" {
		t.Fatalf("after state changes: %+v", es)
	}
	// the finding goes away and comes back: the pair was announced already
	_ = s.ReplaceAssetFindings(ctx, "a", nil)
	_ = s.ReplaceAssetFindings(ctx, "a", fs)
	if es := events(); len(es) != 3 {
		t.Fatalf("a returning pair was announced again: %+v", es)
	}
	// a feed entry change is no new pair either
	fs[0].FeedHash = "changed"
	_ = s.ReplaceAssetFindings(ctx, "a", fs)
	if es := events(); len(es) != 3 {
		t.Fatalf("hash change announced: %+v", es)
	}
	// an asset that leaves the config and returns is announced again
	_ = s.SyncAssets(ctx, nil)
	_ = s.SyncAssets(ctx, []AssetRow{{ID: "a", TenantID: "t1", Kind: "manual", Name: "a", CPEVendor: "v", CPEProduct: "p", VersionSource: "none", Owner: "o", ReviewDays: 30}})
	_ = s.ReplaceAssetFindings(ctx, "a", fs[:1])
	if es := events(); len(es) != 4 {
		t.Fatalf("returning asset: %+v", es)
	}
	// events older than the keep time are dropped by the review-due pass
	*clock = clock.Add(assetEventKeep + time.Hour)
	if _, err := s.QueueReviewDue(ctx); err != nil {
		t.Fatal(err)
	}
	for _, e := range events() {
		if e.Kind == "finding" {
			t.Errorf("old event kept: %+v", e)
		}
	}
}

func TestAssetCursorStartsAtTheEnd(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, _ := reviewStore(t)
	_ = s.ReplaceAssetFindings(ctx, "a", []AssetFinding{finding("a", "CVE-1", AssetAffected, "h")})
	cur, err := s.AssetCursor(ctx, "matrix")
	if err != nil || cur == 0 {
		t.Fatalf("a new target starts at the end of the history: %d %v", cur, err)
	}
	_ = s.ReplaceAssetFindings(ctx, "a", []AssetFinding{finding("a", "CVE-1", AssetAffected, "h"), finding("a", "CVE-2", AssetAffected, "h")})
	es, _ := s.AssetEventsAfter(ctx, cur, 10)
	if len(es) != 1 || es[0].VulnID != "CVE-2" {
		t.Fatalf("after the cursor: %+v", es)
	}
	if err := s.AdvanceAssetCursor(ctx, "matrix", es[0].EventID); err != nil {
		t.Fatal(err)
	}
	_ = s.AdvanceAssetCursor(ctx, "matrix", 1) // never backwards
	if c, _ := s.AssetCursor(ctx, "matrix"); c != es[0].EventID {
		t.Errorf("cursor moved back: %d", c)
	}
}

func TestReviewDueFlagAndEvents(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, clock := reviewStore(t)
	now := *clock
	if !ReviewDue("", 30, now) || ReviewDue(now.Add(-29*24*time.Hour).Format(time.RFC3339Nano), 30, now) || !ReviewDue(now.Add(-31*24*time.Hour).Format(time.RFC3339Nano), 30, now) {
		t.Error("ReviewDue boundaries")
	}
	if !ReviewDue("garbage", 30, now) {
		t.Error("an unreadable time must count as due")
	}
	due := func() []AssetEvent {
		es, _ := s.AssetEventsAfter(ctx, 0, 100)
		var out []AssetEvent
		for _, e := range es {
			if e.Kind == "review_due" {
				out = append(out, e)
			}
		}
		return out
	}
	// never reviewed: both assets are due, once each, however often it runs
	for i := 0; i < 3; i++ {
		if _, err := s.QueueReviewDue(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if es := due(); len(es) != 2 {
		t.Fatalf("never reviewed: %+v", es)
	}
	// a review of a CVE does not reset the asset timer; an ack does
	_ = s.ReplaceAssetFindings(ctx, "a", []AssetFinding{finding("a", "CVE-1", AssetAffected, "h")})
	if _, err := s.AssetReviewScoped(ctx, AllScope, "u", AssetReviewInput{AssetID: "a", VulnID: "CVE-1", Verdict: ReviewMitigated, Note: "n"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AssetReviewScoped(ctx, AllScope, "u", AssetReviewInput{AssetID: "a", Verdict: ReviewAck, Note: "n"}); err != nil {
		t.Fatal(err)
	}
	*clock = clock.Add(31 * 24 * time.Hour)
	if n, err := s.QueueReviewDue(ctx); err != nil || n != 1 {
		t.Fatalf("a falls due again after its review (b is still unreviewed but announced): %d %v", n, err)
	}
	if n, _ := s.QueueReviewDue(ctx); n != 0 {
		t.Errorf("announced twice for the same review: %d", n)
	}
}
