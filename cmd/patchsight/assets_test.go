package main

import (
	"testing"

	"patchsight/internal/config"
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
