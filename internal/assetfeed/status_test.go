package assetfeed

import (
	"context"
	"testing"
	"time"

	"patchsight/internal/store"
)

func TestSummarizeStaleAndNeverClean(t *testing.T) {
	now := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	ts := func(d time.Duration) string { return now.Add(-d).Format(time.RFC3339Nano) }
	manual := gate("m", "")
	saas := gate("s", "")
	saas.Kind = "saas"
	saas.CPEProduct = "cloud"
	assets := []store.AssetRow{manual, saas}

	for name, tc := range map[string]struct {
		feeds      map[string]store.FeedState
		nvdOn      bool
		manStale   bool
		manNever   bool
		saasStale  bool
		manAsOf    string
		staleFeeds int
	}{
		"both fresh": {
			feeds: map[string]store.FeedState{
				"kev":             {LastOK: ts(time.Hour), DataDate: "2026-11-14"},
				"nvd:a:acme:gate": {LastOK: ts(2 * time.Hour), DataDate: "2026-11-15"},
			},
			nvdOn: true, manAsOf: "2026-11-14",
		},
		"kev older than 2 days": {
			feeds: map[string]store.FeedState{
				"kev":             {LastOK: ts(49 * time.Hour), DataDate: "2026-11-13"},
				"nvd:a:acme:gate": {LastOK: ts(time.Hour)},
			},
			nvdOn: true, manStale: true, saasStale: true, manAsOf: "2026-11-13", staleFeeds: 1,
		},
		"nvd older than 2 days, saas unaffected": {
			feeds: map[string]store.FeedState{
				"kev":             {LastOK: ts(time.Hour), DataDate: "2026-11-15"},
				"nvd:a:acme:gate": {LastOK: ts(72 * time.Hour)},
			},
			nvdOn: true, manStale: true, manAsOf: "2026-11-12", staleFeeds: 1,
		},
		"exactly 2 days is not stale": {
			feeds: map[string]store.FeedState{
				"kev":             {LastOK: ts(StaleAfter), DataDate: "2026-11-13"},
				"nvd:a:acme:gate": {LastOK: ts(StaleAfter)},
			},
			nvdOn: true, manAsOf: "2026-11-13",
		},
		"nothing fetched ever": {
			feeds: nil, nvdOn: true, manStale: true, manNever: true, saasStale: true, staleFeeds: 2,
		},
		"nvd not configured": {
			feeds: map[string]store.FeedState{"kev": {LastOK: ts(time.Hour), DataDate: "2026-11-15"}},
			nvdOn: false, manStale: true, manAsOf: "2026-11-15", staleFeeds: 1,
		},
	} {
		t.Run(name, func(t *testing.T) {
			views, ov := Summarize(assets, nil, tc.feeds, tc.nvdOn, now)
			m, s := views[0], views[1]
			if m.Stale != tc.manStale || m.NotChecked != tc.manNever || s.Stale != tc.saasStale {
				t.Errorf("manual stale %v never %v, saas stale %v", m.Stale, m.NotChecked, s.Stale)
			}
			if m.AsOf != tc.manAsOf {
				t.Errorf("as of %q, want %q", m.AsOf, tc.manAsOf)
			}
			if len(ov.StaleFeeds) != tc.staleFeeds {
				t.Errorf("stale feeds %v, want %d", ov.StaleFeeds, tc.staleFeeds)
			}
		})
	}
}

func TestFeedStateEndToEnd(t *testing.T) {
	e := newEnv(t, gate("g", ""))
	ctx := context.Background()
	// KEV downloaded before vendor names were kept: counts as never fetched
	if err := e.st.ReplaceKEV(ctx, []store.KEVRow{{CVE: "CVE-2026-0001", DateAdded: "2026-01-01"}}, "2026-11-01"); err != nil {
		t.Fatal(err)
	}
	states, _ := e.st.AssetFeedStates(ctx, store.AllScope)
	if states["kev"].LastOK != "" {
		t.Errorf("a KEV catalogue without vendor names counts as fetched: %+v", states["kev"])
	}
	if err := e.st.ReplaceKEV(ctx, []store.KEVRow{{CVE: "CVE-2026-0001", DateAdded: "2026-01-01", Vendor: "Acme", Product: "Gate"}}, "2026-11-01"); err != nil {
		t.Fatal(err)
	}
	states, _ = e.st.AssetFeedStates(ctx, store.AllScope)
	if states["kev"].LastOK == "" || states["kev"].DataDate != "2026-11-01" {
		t.Errorf("kev state %+v", states["kev"])
	}
	// the state of a product that is not in scope is not returned
	if err := e.st.SyncAssets(ctx, []store.AssetRow{gate("g", ""), {ID: "h", TenantID: "t2", Kind: "manual", Name: "h", CPEPart: "a", CPEVendor: "secret", CPEProduct: "box", VersionSource: "none", Owner: "o", ReviewDays: 90}}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveNVD(ctx, "a:secret:box", nil, true); err != nil {
		t.Fatal(err)
	}
	states, _ = e.st.AssetFeedStates(ctx, store.TenantScope("default"))
	for k := range states {
		if k == "nvd:a:secret:box" {
			t.Error("feed state of another tenant's product returned")
		}
	}
}
