package assetfeed

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
)

// summary reads the assets of a scope the way the page and the status API do.
func summary(t *testing.T, e *env, sc store.Scope, now time.Time) ([]AssetView, Overview) {
	t.Helper()
	ctx := context.Background()
	as, err := e.st.ListAssetsScoped(ctx, sc)
	if err != nil {
		t.Fatal(err)
	}
	fs, _ := e.st.ListAssetFindingsScoped(ctx, sc)
	rs, err := e.st.LatestAssetReviewsScoped(ctx, sc)
	if err != nil {
		t.Fatal(err)
	}
	feeds, _ := e.st.AssetFeedStates(ctx, sc)
	return SummarizeReviewed(as, fs, rs, feeds, true, nil, now)
}

func review(t *testing.T, e *env, asset, cve, verdict string) {
	t.Helper()
	if _, err := e.st.AssetReviewScoped(context.Background(), store.AllScope, "ann@x", store.AssetReviewInput{AssetID: asset, VulnID: cve, Verdict: verdict, Note: "checked"}); err != nil {
		t.Fatal(err)
	}
}

func TestReviewSilencesUntilTheFeedEntryChanges(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, gate("g", "2.5.0"))
	e.fake.body = nvdJSON(1, cve("CVE-2026-1111", 9.8, "2.0", "3.0"))
	e.r.Once(ctx)
	if _, ov := summary(t, e, store.AllScope, e.now); ov.Affected != 1 {
		t.Fatalf("before the review: %+v", ov)
	}
	for _, v := range []string{store.ReviewNotAffected, store.ReviewMitigated} {
		review(t, e, "g", "CVE-2026-1111", v)
		views, ov := summary(t, e, store.AllScope, e.now)
		if ov.Affected != 0 || views[0].Silenced != 1 || !views[0].Items[0].Silenced || views[0].Items[0].Review.Verdict != v {
			t.Fatalf("%s: review does not silence: %+v %+v", v, ov, views[0])
		}
		// recomputing from the same feed data keeps it quiet: the hash is stable
		if err := e.r.Recompute(ctx); err != nil {
			t.Fatal(err)
		}
		if _, ov := summary(t, e, store.AllScope, e.now); ov.Affected != 0 {
			t.Fatalf("%s: a recompute without a feed change woke the CVE: %+v", v, ov)
		}
	}
	// the acknowledged verdict never silences
	review(t, e, "g", "CVE-2026-1111", store.ReviewAffected)
	if _, ov := summary(t, e, store.AllScope, e.now); ov.Affected != 1 {
		t.Fatalf("affected-acknowledged must stay an alert: %+v", ov)
	}
	review(t, e, "g", "CVE-2026-1111", store.ReviewNotAffected)
	// the NVD entry changes (a wider range): the review stops silencing
	rows, err := e.st.ListNVD(ctx, "a:acme:gate")
	if err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
	rows[0].Configs = strings.Replace(rows[0].Configs, `"2.0"`, `"1.0"`, 1)
	if rows[0].Configs == "" || !strings.Contains(rows[0].Configs, `"1.0"`) {
		t.Fatalf("fixture: %s", rows[0].Configs)
	}
	if err := e.st.SaveNVD(ctx, "a:acme:gate", rows, false); err != nil {
		t.Fatal(err)
	}
	if err := e.r.Recompute(ctx); err != nil {
		t.Fatal(err)
	}
	views, ov := summary(t, e, store.AllScope, e.now)
	if ov.Affected != 1 || views[0].Silenced != 0 || !views[0].Items[0].Outdated || views[0].Items[0].State != store.AssetAffected {
		t.Fatalf("a changed entry must un-silence: %+v %+v", ov, views[0].Items[0])
	}
	// a new review of the new entry silences again
	review(t, e, "g", "CVE-2026-1111", store.ReviewMitigated)
	if _, ov := summary(t, e, store.AllScope, e.now); ov.Affected != 0 {
		t.Fatalf("re-review: %+v", ov)
	}
	// a version change un-silences too: the reasoning may no longer hold
	a := gate("g", "2.6.0")
	if err := e.st.SyncAssets(ctx, []store.AssetRow{a}); err != nil {
		t.Fatal(err)
	}
	if err := e.r.Recompute(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ov := summary(t, e, store.AllScope, e.now); ov.Affected != 1 {
		t.Fatalf("a version change must un-silence: %+v", ov)
	}
}

func TestEntryHashCoversWhatTheDecisionUsed(t *testing.T) {
	base := Candidate{VulnID: "CVE-1", Source: "nvd", CVSS: 7.5, Ranges: []Range{{StartIncl: "1.0", EndExcl: "2.0"}}}
	h := entryHash("1.5", base)
	if h != entryHash("1.5", base) {
		t.Fatal("not stable")
	}
	kev := base
	kev.KEV = true
	wider := base
	wider.Ranges = []Range{{StartIncl: "1.0", EndExcl: "3.0"}}
	score := base
	score.CVSS = 9.8
	for name, c := range map[string]string{
		"new KEV listing": entryHash("1.5", kev), "new range": entryHash("1.5", wider),
		"new score": entryHash("1.5", score), "new version": entryHash("1.6", base), "version gone": entryHash("", base),
	} {
		if c == h {
			t.Errorf("%s does not change the hash", name)
		}
	}
}

func TestSaasAndVersionlessAreNeverSilencedAutomatically(t *testing.T) {
	ctx := context.Background()
	saas := gate("s", "")
	saas.Kind, saas.CPEProduct = "saas", "cloud"
	e := newEnv(t, gate("v", ""), saas)
	e.fake.body = nvdJSON(1, cve("CVE-2026-1111", 9.8, "2.0", "3.0"))
	e.r.Once(ctx)
	views, ov := summary(t, e, store.AllScope, e.now)
	if ov.Assess != 1 || ov.Affected != 0 {
		t.Fatalf("versionless critical: %+v", ov)
	}
	for _, v := range views {
		for _, it := range v.Items {
			if it.Silenced || it.Review != nil {
				t.Errorf("%s: silenced without a review: %+v", v.Asset.ID, it)
			}
		}
	}
	// a review may silence it; a feed change brings it back
	review(t, e, "v", "CVE-2026-1111", store.ReviewMitigated)
	if _, ov := summary(t, e, store.AllScope, e.now); ov.Assess != 0 {
		t.Fatalf("review of a versionless finding: %+v", ov)
	}
}

func TestReviewDueFlagFollowsTheAssetLevelReview(t *testing.T) {
	ctx := context.Background()
	a := gate("g", "2.5.0")
	a.ReviewDays = 30
	e := newEnv(t, a)
	e.fake.body = nvdJSON(1, cve("CVE-2026-1111", 9.8, "2.0", "3.0"))
	e.r.Once(ctx)
	views, ov := summary(t, e, store.AllScope, time.Now())
	if !views[0].ReviewDue || ov.ReviewDue != 1 || views[0].LastReview != nil {
		t.Fatalf("never reviewed: %+v %+v", views[0], ov)
	}
	// a CVE verdict is not an asset review
	review(t, e, "g", "CVE-2026-1111", store.ReviewMitigated)
	if views, _ := summary(t, e, store.AllScope, time.Now()); !views[0].ReviewDue {
		t.Fatal("a CVE review reset the asset timer")
	}
	review(t, e, "g", "", store.ReviewAck)
	views, ov = summary(t, e, store.AllScope, time.Now())
	if views[0].ReviewDue || ov.ReviewDue != 0 || views[0].LastReview == nil || views[0].LastReview.Verdict != store.ReviewAck {
		t.Fatalf("after the ack: %+v %+v", views[0], ov)
	}
	// 29 days: not yet. 31 days: due again.
	if views, _ := summary(t, e, store.AllScope, time.Now().Add(29*24*time.Hour)); views[0].ReviewDue {
		t.Error("due after 29 of 30 days")
	}
	if views, ov := summary(t, e, store.AllScope, time.Now().Add(31*24*time.Hour)); !views[0].ReviewDue || ov.ReviewDue != 1 {
		t.Error("not due after 31 of 30 days")
	}
	// the ack does not make the asset clean: the CVE review still decides, and an ack silences nothing
	review(t, e, "g", "CVE-2026-1111", store.ReviewAffected)
	if _, ov := summary(t, e, store.AllScope, time.Now()); ov.Affected != 1 {
		t.Fatalf("ack must not silence a finding: %+v", ov)
	}
}

func TestCountsForIsTenantFiltered(t *testing.T) {
	ctx := context.Background()
	a, b := gate("alpha", "2.5.0"), gate("bravo", "2.5.0")
	a.TenantID, b.TenantID = "ta", "tb"
	z := zabbixAsset()
	z.ID, z.TenantID = "bravo-z", "tb"
	e := newEnv(t, a, b, z)
	e.fake.body = nvdJSON(1, cve("CVE-2026-1111", 9.8, "2.0", "3.0"))
	e.r.Once(ctx)
	// bravo-z has no item value: version unknown. Its stale/never feeds count for its tenant only.
	cnt := func(sc store.Scope) Counts {
		t.Helper()
		c, err := CountsFor(ctx, e.st, sc, true, nil, e.now)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	all, ta, tb := cnt(store.AllScope), cnt(store.TenantScope("ta")), cnt(store.TenantScope("tb"))
	if ta.Assets != 1 || ta.Affected != 1 || ta.ReviewDue != 1 || ta.VersionUnknown != 0 {
		t.Errorf("tenant a: %+v", ta)
	}
	if tb.Assets != 2 || tb.Affected != 1 || tb.Assess != 1 || tb.ReviewDue != 2 || tb.VersionUnknown != 1 {
		t.Errorf("tenant b: %+v", tb)
	}
	if all.Affected != 2 || all.Assess != 1 || all.ReviewDue != 3 || all.VersionUnknown != 1 || all.Assets != 3 {
		t.Errorf("all: %+v", all)
	}
	if c := cnt(store.TenantScope("nobody")); c != (Counts{}) {
		t.Errorf("unknown tenant: %+v", c)
	}
	if c := cnt(store.Scope{}); c != (Counts{}) {
		t.Errorf("empty scope: %+v", c)
	}
	// reviews of tenant b change tenant b's numbers only
	review(t, e, "bravo", "CVE-2026-1111", store.ReviewNotAffected)
	review(t, e, "bravo", "", store.ReviewAck)
	if got := cnt(store.TenantScope("ta")); got != ta {
		t.Errorf("tenant a changed by b's review: %+v", got)
	}
	if got := cnt(store.TenantScope("tb")); got.Affected != 0 || got.ReviewDue != 1 {
		t.Errorf("tenant b after review: %+v", got)
	}
}

func TestStaleFeedCounted(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, gate("g", "2.5.0"))
	// no fetch ever happened: kev and nvd are both missing
	c, err := CountsFor(ctx, e.st, store.AllScope, true, nil, e.now)
	if err != nil || c.FeedsStale != 2 {
		t.Fatalf("never fetched: %+v %v", c, err)
	}
	e.fake.body = nvdJSON(0)
	e.r.Once(ctx)
	// NVD is fresh now; KEV is only fetched by the exploit loop, so it is still missing
	c, _ = CountsFor(ctx, e.st, store.AllScope, true, nil, e.now)
	if c.FeedsStale != 1 {
		t.Fatalf("after an NVD fetch: %+v", c)
	}
	c, _ = CountsFor(ctx, e.st, store.AllScope, true, nil, e.now.Add(3*24*time.Hour))
	if c.FeedsStale != 2 {
		t.Fatalf("three days later: %+v", c)
	}
}
