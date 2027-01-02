package main

import (
	"context"
	"log/slog"
	"path/filepath"
	"testing"

	"patchsight/internal/assetfeed"
	"patchsight/internal/config"
	"patchsight/internal/store"
)

func TestAssetRows(t *testing.T) {
	cfg := &config.Config{Assets: []config.Asset{
		{ID: "z", Tenant: "t", Kind: config.AssetZabbix, ReviewDays: 90},
		{ID: "m", Tenant: "t", Kind: config.AssetManual, Version: "1.2", ReviewDays: 90},
		{ID: "mu", Tenant: "t", Kind: config.AssetManual, ReviewDays: 90},
		{ID: "s", Tenant: "t", Kind: config.AssetSaaS, ReviewDays: 90},
	}}
	want := map[string]string{"z": "zabbix", "m": "config", "mu": "none", "s": "none"}
	rows := assetRows(cfg)
	if len(rows) != len(want) {
		t.Fatalf("rows: %d", len(rows))
	}
	for _, r := range rows {
		if r.VersionSource != want[r.ID] || r.TenantID != "t" {
			t.Errorf("%s: %+v", r.ID, r)
		}
	}
}

func TestDisabledAssetFeedsClearThirdParty(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "db", ZabbixID: "1"}}); err != nil {
		t.Fatal(err)
	}
	m := store.ThirdPartyMatch{Host: "db", Name: "pg", Version: "17", Upstream: "17", CPEs: []string{"a:postgresql:postgresql"}}
	if err := st.SaveThirdPartyMatches(ctx, true, []store.ThirdPartyMatch{m}); err != nil {
		t.Fatal(err)
	}
	f := store.Finding{Host: m.Host, Pkg: m.Name, Installed: m.Version, VulnID: "CVE-2026-5001", Severity: "HIGH"}
	if err := st.SaveThirdPartyFindings(ctx, []store.Finding{f}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScan(ctx, "db", "h", "v", []store.Finding{{Pkg: "normal", Installed: "1", VulnID: "CVE-2026-5002", Severity: "HIGH"}}); err != nil {
		t.Fatal(err)
	}
	if fs, _, err := st.ListFindings(ctx, "db", "", 10); err != nil || len(fs) != 2 {
		t.Fatalf("before: %+v %v", fs, err)
	}
	if err := startAssetFeeds(ctx, &config.Config{}, st, slog.Default()); err != nil {
		t.Fatal(err)
	}
	if ms, err := st.ThirdPartyMatches(ctx); err != nil || len(ms) != 0 {
		t.Fatalf("mappings: %+v %v", ms, err)
	}
	if fs, _, err := st.ListFindings(ctx, "db", "", 10); err != nil || len(fs) != 1 || fs[0].Pkg != "normal" {
		t.Fatalf("after: %+v %v", fs, err)
	}
}

// The same with a feed loop for other sources: the matches go before the loop runs.
func TestDisabledThirdPartyClearsWithFeedLoop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	defer cancel() // runs first: nothing uses the closed database
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "db", ZabbixID: "1"}}); err != nil {
		t.Fatal(err)
	}
	m := store.ThirdPartyMatch{Host: "db", Name: "pg", Version: "17", Upstream: "17", CPEs: []string{"a:postgresql:postgresql"}}
	if err := st.SaveThirdPartyMatches(ctx, true, []store.ThirdPartyMatch{m}); err != nil {
		t.Fatal(err)
	}
	f := store.Finding{Host: m.Host, Pkg: m.Name, Installed: m.Version, VulnID: "CVE-2026-5001", Severity: "HIGH"}
	if err := st.SaveThirdPartyFindings(ctx, []store.Finding{f}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScan(ctx, "db", "h", "v", []store.Finding{{Pkg: "normal", Installed: "1", VulnID: "CVE-2026-5002", Severity: "HIGH"}}); err != nil {
		t.Fatal(err)
	}
	if fs, _, err := st.ListFindings(ctx, "db", "", 10); err != nil || len(fs) != 2 {
		t.Fatalf("before: %+v %v", fs, err)
	}
	// The loop is not started. The checks run inside the start of the runner: the cleanup must be done before it.
	started := 0
	old := startFeedRunner
	startFeedRunner = func(context.Context, *assetfeed.Runner) {
		started++
		if ms, err := st.ThirdPartyMatches(ctx); err != nil || len(ms) != 0 {
			t.Errorf("mappings when the loop starts: %+v %v", ms, err)
		}
		if fs, _, err := st.ListFindings(ctx, "db", "", 10); err != nil || len(fs) != 1 || fs[0].Pkg != "normal" {
			t.Errorf("findings when the loop starts: %+v %v", fs, err)
		}
	}
	defer func() { startFeedRunner = old }()
	if err := startAssetFeeds(ctx, &config.Config{Assets: []config.Asset{{ID: "m", Tenant: "t", Kind: config.AssetManual, ReviewDays: 90}}}, st, slog.Default()); err != nil {
		t.Fatal(err)
	}
	if started != 1 {
		t.Fatalf("feed loop started %d times, want 1 (the test needs it present but stopped)", started)
	}
}
