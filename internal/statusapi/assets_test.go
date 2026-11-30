package statusapi

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"patchsight/internal/assetfeed"
	"patchsight/internal/store"
)

type assetCounters struct {
	Assets *struct {
		Affected       int `json:"affected"`
		Assess         int `json:"assess"`
		ReviewDue      int `json:"review_due"`
		VersionUnknown int `json:"version_unknown"`
	} `json:"assets"`
	Feeds *struct {
		Stale int `json:"stale"`
	} `json:"feeds"`
}

func assetFixture(t *testing.T, tenants ...string) (*store.Store, http.Handler) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	ctx := context.Background()
	row := func(id, tenant, kind, src string) store.AssetRow {
		return store.AssetRow{ID: id, TenantID: tenant, Kind: kind, Name: id, CPEPart: "a", CPEVendor: "vendor-" + id, CPEProduct: "p",
			Version: "1.0", VersionSource: src, Owner: "o", ReviewDays: 30}
	}
	if err := s.SyncAssets(ctx, []store.AssetRow{
		row("alpha-fw", "a", "manual", "config"),
		row("bravo-fw", "b", "manual", "config"),
		row("bravo-zx", "b", "zabbix", "zabbix"), // no item value yet: version unknown
	}); err != nil {
		t.Fatal(err)
	}
	for id, f := range map[string]store.AssetFinding{
		"alpha-fw": {VulnID: "CVE-2026-1001", Source: "nvd", State: store.AssetAffected, Severity: "HIGH", FeedHash: "h"},
		"bravo-fw": {VulnID: "CVE-2026-2002", Source: "nvd", State: store.AssetAffected, Severity: "HIGH", FeedHash: "h"},
		"bravo-zx": {VulnID: "CVE-2026-2003", Source: "kev", State: store.AssetAssess, Severity: "CRITICAL", FeedHash: "h"},
	} {
		f.AssetID, f.Reason = id, "r"
		if err := s.ReplaceAssetFindings(ctx, id, []store.AssetFinding{f}); err != nil {
			t.Fatal(err)
		}
	}
	nvdOn := true
	return s, HandlerTenants(s, Health{Assets: func(ctx context.Context, sc store.Scope, now time.Time) (assetfeed.Counts, error) {
		return assetfeed.CountsFor(ctx, s, sc, nvdOn, nil, now)
	}}, fixed, tenants)
}

func counters(t *testing.T, h http.Handler, path string) (assetCounters, string) {
	t.Helper()
	w := do(h, "GET", path)
	if w.Code != 200 {
		t.Fatalf("%s: %d %s", path, w.Code, w.Body)
	}
	var c assetCounters
	if err := json.Unmarshal(w.Body.Bytes(), &c); err != nil {
		t.Fatal(err)
	}
	return c, w.Body.String()
}

func TestStatusAssetCountersGlobalAndPerTenant(t *testing.T) {
	_, h := assetFixture(t, "a", "b")
	g, body := counters(t, h, "/api/v1/status")
	if g.Assets == nil || g.Feeds == nil {
		t.Fatalf("no assets or feeds object: %s", body)
	}
	// no feed was ever fetched: kev, nvd for 3 assets (three CPE keys) are all stale
	if *g.Assets != (struct {
		Affected       int `json:"affected"`
		Assess         int `json:"assess"`
		ReviewDue      int `json:"review_due"`
		VersionUnknown int `json:"version_unknown"`
	}{Affected: 2, Assess: 1, ReviewDue: 3, VersionUnknown: 1}) {
		t.Errorf("global assets: %+v", *g.Assets)
	}
	if g.Feeds.Stale != 4 {
		t.Errorf("global stale feeds: %d, want 4 (kev and three nvd keys)", g.Feeds.Stale)
	}
	a, abody := counters(t, h, "/api/v1/status/tenant/a")
	if a.Assets == nil || a.Assets.Affected != 1 || a.Assets.Assess != 0 || a.Assets.ReviewDue != 1 || a.Assets.VersionUnknown != 0 || a.Feeds.Stale != 2 {
		t.Errorf("tenant a: %+v %+v", a.Assets, a.Feeds)
	}
	b, bbody := counters(t, h, "/api/v1/status/tenant/b")
	if b.Assets.Affected != 1 || b.Assets.Assess != 1 || b.Assets.ReviewDue != 2 || b.Assets.VersionUnknown != 1 || b.Feeds.Stale != 3 {
		t.Errorf("tenant b: %+v %+v", b.Assets, b.Feeds)
	}
	// numbers only: no asset name, CVE id or vendor in any response
	for _, body := range []string{body, abody, bbody} {
		for _, bad := range []string{"alpha-fw", "bravo", "CVE-2026", "vendor-"} {
			if strings.Contains(body, bad) {
				t.Errorf("response contains %q: %s", bad, body)
			}
		}
	}
	// tenant a's response says nothing about tenant b's assets
	if strings.Contains(abody, `"affected":2`) {
		t.Errorf("tenant a sees the global count: %s", abody)
	}
}

func TestStatusAssetCountersFollowReviewsAndFeeds(t *testing.T) {
	s, h := assetFixture(t, "a", "b")
	ctx := context.Background()
	// a valid review silences the CVE; an asset review resets the timer
	if _, err := s.AssetReviewScoped(ctx, store.AllScope, "u", store.AssetReviewInput{AssetID: "alpha-fw", VulnID: "CVE-2026-1001", Verdict: store.ReviewNotAffected, Note: "n"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AssetReviewScoped(ctx, store.AllScope, "u", store.AssetReviewInput{AssetID: "alpha-fw", Verdict: store.ReviewAck, Note: "n"}); err != nil {
		t.Fatal(err)
	}
	a, _ := counters(t, h, "/api/v1/status/tenant/a")
	if a.Assets.Affected != 0 || a.Assets.ReviewDue != 0 {
		t.Errorf("tenant a after the review: %+v", a.Assets)
	}
	if b, _ := counters(t, h, "/api/v1/status/tenant/b"); b.Assets.Affected != 1 || b.Assets.ReviewDue != 2 {
		t.Errorf("tenant b changed by a's review: %+v", b.Assets)
	}
	// a changed feed entry brings the CVE back
	f := store.AssetFinding{AssetID: "alpha-fw", VulnID: "CVE-2026-1001", Source: "nvd", State: store.AssetAffected, Severity: "HIGH", Reason: "r", FeedHash: "changed"}
	if err := s.ReplaceAssetFindings(ctx, "alpha-fw", []store.AssetFinding{f}); err != nil {
		t.Fatal(err)
	}
	if a, _ := counters(t, h, "/api/v1/status/tenant/a"); a.Assets.Affected != 1 {
		t.Errorf("tenant a after a feed change: %+v", a.Assets)
	}
	// fresh feeds: tenant a has no stale feed any more
	if err := s.ReplaceKEV(ctx, []store.KEVRow{{CVE: "CVE-2026-9999", DateAdded: "2026-11-01", Vendor: "other", Product: "thing"}}, "2026-11-08"); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveNVD(ctx, "a:vendor-alpha-fw:p", nil, true); err != nil {
		t.Fatal(err)
	}
	if a, _ := counters(t, h, "/api/v1/status/tenant/a"); a.Feeds.Stale != 0 {
		t.Errorf("tenant a with fresh feeds: %+v", a.Feeds)
	}
	if b, _ := counters(t, h, "/api/v1/status/tenant/b"); b.Feeds.Stale != 2 {
		t.Errorf("tenant b still has two stale nvd feeds: %+v", b.Feeds)
	}
}

func TestStatusWithoutAssetsHasNoAssetObjects(t *testing.T) {
	_, h := tenantFixture(t, "a")
	for _, p := range []string{"/api/v1/status", "/api/v1/status/tenant/a"} {
		body := do(h, "GET", p).Body.String()
		if strings.Contains(body, `"assets"`) || strings.Contains(body, `"feeds"`) {
			t.Errorf("%s has asset objects without an assets file: %s", p, body)
		}
	}
}

func TestStatusAssetErrorIs500(t *testing.T) {
	h := Handler(fakeSrc{}, Health{Assets: func(context.Context, store.Scope, time.Time) (assetfeed.Counts, error) {
		return assetfeed.Counts{}, context.DeadlineExceeded
	}}, fixed)
	w := do(h, "GET", "/api/v1/status")
	if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "deadline") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}
