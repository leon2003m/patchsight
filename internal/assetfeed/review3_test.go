package assetfeed

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"patchsight/internal/store"
)

// An NVD entry whose cpeMatch objects lack the vulnerable flag or the criteria does not replace known ranges.
func TestIncompleteCPEMatchKeepsRanges(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	const crit = `"criteria":"cpe:2.3:a:acme:gate:*:*:*:*:*:*:*:*"`
	save := func(match string) store.NVDRow {
		t.Helper()
		var v nvdCVE
		if err := json.Unmarshal([]byte(`{"id":"CVE-2099-0001","configurations":[{"nodes":[{"cpeMatch":[`+match+`]}]}]}`), &v); err != nil {
			t.Fatal(err)
		}
		row, err := toRow(v, "a", "acme", "gate")
		if err != nil {
			t.Fatal(err)
		}
		if err := s.SaveNVD(ctx, "a:acme:gate", []store.NVDRow{row}, false); err != nil {
			t.Fatal(err)
		}
		rows, err := s.ListNVD(ctx, "a:acme:gate")
		if err != nil || len(rows) != 1 {
			t.Fatal(rows, err)
		}
		return rows[0]
	}
	first := save(`{"vulnerable":true,` + crit + `,"versionEndExcluding":"2.0"}`)
	for _, m := range []string{`{` + crit + `,"versionEndExcluding":"2.0"}`, `{"vulnerable":true}`, `{}`, `null`} {
		if got := save(m); got.Configs != first.Configs {
			t.Errorf("%s: ranges %s, were %s", m, got.Configs, first.Configs)
		}
	}
	// a range that an incomplete entry does name is added to the known ones
	got := save(`{"vulnerable":true,` + crit + `,"versionEndExcluding":"3.0"},{}`)
	if !strings.Contains(got.Configs, `"2.0"`) || !strings.Contains(got.Configs, `"3.0"`) {
		t.Errorf("merged ranges: %s", got.Configs)
	}
}

// A review of one product of a confirmation does not quiet the corrected product.
func TestReviewHashHoldsConfirmedProduct(t *testing.T) {
	nvd := []store.NVDRow{{CVE: "CVE-2099-0001", CVSS: 7, Configs: `[{"ee":"2.0"}]`}}
	hash := func(product string) string {
		t.Helper()
		fs := findingsAll(store.AssetRow{ID: store.UnmanagedAssetID(1), CPEVendor: "acme", CPEProduct: product, Version: "1.0"}, nil, nvd, nil)
		if len(fs) != 1 {
			t.Fatal(fs)
		}
		return fs[0].FeedHash
	}
	if hash("a") == hash("b") {
		t.Error("the same hash for two products")
	}
}
