package assetfeed

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
)

func floodAsset(tenant, id, product string) store.AssetRow {
	a := gate(id, "2.5")
	a.TenantID, a.CPEProduct = tenant, product
	return a
}

// Many new NVD keys of one tenant must not delay Recompute or starve another tenant:
// one round does a bounded number of requests, serves the tenants in turn, and the
// keys left over are fetched in later rounds. Until then they show as "never fetched".
func TestOnceBoundsNVDFetchesAndStaysFair(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, gate("g1", "2.5"))
	e.fake.body = nvdJSON(1, cve("CVE-2026-1111", 7.5, "2.0", "3.0"))
	e.r.Once(ctx) // g1 is fetched and has findings
	if len(findings(t, e)) == 0 {
		t.Fatal("setup: no finding for g1")
	}

	assets := []store.AssetRow{gate("g1", "2.5")}
	for i := 0; i < 300; i++ {
		assets = append(assets, floodAsset("a", fmt.Sprintf("f%d", i), fmt.Sprintf("flood%03d", i)))
	}
	assets = append(assets, floodAsset("b", "solo", "solo"))
	if err := e.st.SyncAssets(ctx, assets); err != nil {
		t.Fatal(err)
	}
	// Findings of g1 are removed: only a Recompute in the same round can bring them back.
	if err := e.st.ReplaceAssetFindings(ctx, "g1", nil); err != nil {
		t.Fatal(err)
	}

	var slept time.Duration
	e.r.Sleep = func(_ context.Context, d time.Duration) error { slept += d; return nil }
	e.fake.queries = nil
	e.r.Once(ctx)

	if n := len(e.fake.queries); n > 11 {
		t.Errorf("%d NVD requests in one round, want at most 11", n)
	}
	if slept > time.Minute {
		t.Errorf("pacing in one round %s, want at most 1m", slept)
	}
	soloSeen := false
	for _, q := range e.fake.queries {
		if strings.Contains(q, "solo") {
			soloSeen = true
		}
	}
	if !soloSeen {
		t.Error("the key of the other tenant was not fetched in the first round")
	}
	hasG1 := false
	for k := range findings(t, e) {
		if strings.HasPrefix(k, "g1/") {
			hasG1 = true
		}
	}
	if !hasG1 {
		t.Error("Recompute did not run in the same round")
	}

	// A key that is not fetched yet is "never fetched", not clean.
	states, err := e.st.AssetFeedStates(ctx, store.AllScope)
	if err != nil {
		t.Fatal(err)
	}
	pending := 0
	for i := 0; i < 300; i++ {
		if _, ok := states["nvd:a:acme:"+fmt.Sprintf("flood%03d", i)]; !ok {
			pending++
			if fi := feedInfo(fmt.Sprintf("nvd a:acme:flood%03d", i), states, true, e.now); !fi.Never || !fi.Stale {
				t.Fatalf("unfetched key flood%03d is not shown as never fetched: %+v", i, fi)
			}
		}
	}
	if pending == 0 {
		t.Fatal("all keys fetched in one round")
	}

	for round := 0; round < 60; round++ {
		e.r.Once(ctx)
	}
	if n := len(e.fake.queries); n != 301 {
		t.Errorf("after many rounds %d requests, want 301 (every key once)", n)
	}
	states, _ = e.st.AssetFeedStates(ctx, store.AllScope)
	for i := 0; i < 300; i++ {
		if st := states["nvd:a:acme:"+fmt.Sprintf("flood%03d", i)]; st.LastOK == "" {
			t.Fatalf("flood%03d never fetched in later rounds", i)
		}
	}
}
