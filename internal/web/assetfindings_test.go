package web

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
)

// assetFeeds replaces the feed states the page reads.
type assetFeeds struct {
	webStore
	states map[string]store.FeedState
}

func (a assetFeeds) AssetFeedStates(context.Context, store.Scope) (map[string]store.FeedState, error) {
	return a.states, nil
}

func fresh(h time.Duration) store.FeedState {
	t := time.Now().Add(-h).UTC()
	return store.FeedState{LastOK: t.Format(time.RFC3339Nano), DataDate: t.Format("2006-01-02")}
}

func TestAssetsPageShowsFindingsScopedAndNeverClean(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	for name, tc := range map[string]struct {
		h         http.Header
		want, not []string
	}{
		"tenant a": {uAViewer, []string{"CVE-2026-7001", "alpha reason", "1 affected"}, []string{"CVE-2026-7002", "bravo-secret-reason", "KEV"}},
		"global":   {uGViewer, []string{"CVE-2026-7001", "CVE-2026-7002", "bravo-secret-reason", "1 to assess"}, nil},
	} {
		b := do(e.env, "GET", "/assets", tc.h, nil).Body.String()
		for _, s := range tc.want {
			if !strings.Contains(b, s) {
				t.Errorf("%s: %q missing", name, s)
			}
		}
		for _, s := range tc.not {
			if strings.Contains(b, s) {
				t.Errorf("%s: leaks %q", name, s)
			}
		}
	}
}

func TestAssetsPageFeedStates(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	real := e.srv.store
	e.srv.assetsNVD = true
	get := func(states map[string]store.FeedState) string {
		e.srv.store = assetFeeds{real, states}
		return do(e.env, "GET", "/assets", uAAdmin, nil).Body.String()
	}
	// everything fresh, but the asset has a finding: the finding is shown
	// and the page does not claim "no matching advisory"
	ok := map[string]store.FeedState{"kev": fresh(time.Hour), "nvd:a:alphavendor:fw": fresh(time.Hour)}
	b := get(ok)
	if strings.Contains(b, "feed stale") || strings.Contains(b, "not checked yet") {
		t.Error("fresh feeds shown as stale")
	}
	if strings.Contains(b, "no matching advisory known as of") {
		t.Error("an asset with a finding says no matching advisory")
	}
	// stale: older than 2 days -> banner and per-asset label
	stale := map[string]store.FeedState{"kev": fresh(49 * time.Hour), "nvd:a:alphavendor:fw": fresh(time.Hour)}
	b = get(stale)
	if !strings.Contains(b, "feed stale") || !strings.Contains(b, "<code>kev</code>") {
		t.Errorf("stale feed not shown: %s", b)
	}
	// NVD not configured: never current
	e.srv.assetsNVD = false
	if b = get(ok); !strings.Contains(b, "feed stale") {
		t.Error("an asset without an NVD feed shown as current")
	}
	// nothing is ever "clean"
	if strings.Contains(strings.ToLower(b), "clean") {
		t.Error("page says clean")
	}
	// the other tenant's feed name is not shown to tenant A
	e.srv.assetsNVD = true
	if b = get(map[string]store.FeedState{"kev": fresh(time.Hour)}); strings.Contains(b, "bravovendor") {
		t.Error("another tenant's product name in the feed banner")
	}
}

func TestAssetsPageNoMatchingAdvisoryWording(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	// remove alpha's finding: with fresh feeds the best state is "no matching advisory known as of"
	if err := e.st.ReplaceAssetFindings(context.Background(), "alpha-fw", nil); err != nil {
		t.Fatal(err)
	}
	e.srv.assetsNVD = true
	e.srv.store = assetFeeds{e.srv.store, map[string]store.FeedState{"kev": fresh(time.Hour), "nvd:a:alphavendor:fw": fresh(time.Hour)}}
	b := do(e.env, "GET", "/assets", uAViewer, nil).Body.String()
	if !strings.Contains(b, "no matching advisory known as of "+time.Now().Add(-time.Hour).UTC().Format("2006-01-02")) {
		t.Errorf("wording missing: %s", b)
	}
	if strings.Contains(strings.ToLower(b), "clean") || strings.Contains(strings.ToLower(b), "no vulnerabilities") {
		t.Error("claims a clean state")
	}
}
