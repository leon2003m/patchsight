package assetfeed

import (
	"testing"

	"patchsight/internal/store"
)

func TestDecide(t *testing.T) {
	rng := func(si, ee string) []Range { return []Range{{StartIncl: si, EndExcl: ee}} }
	for _, tc := range []struct {
		name    string
		version string
		c       Candidate
		state   string
		listed  bool
	}{
		// versionless
		{"versionless critical", "", Candidate{CVSS: 9.8}, store.AssetAssess, true},
		{"versionless KEV", "", Candidate{KEV: true, CVSS: -1}, store.AssetAssess, true},
		{"versionless KEV with low score", "", Candidate{KEV: true, CVSS: 3}, store.AssetAssess, true},
		{"versionless high is info only", "", Candidate{CVSS: 8.1}, store.AssetInfo, true},
		{"versionless medium is info only", "", Candidate{CVSS: 5}, store.AssetInfo, true},
		{"versionless low is info only", "", Candidate{CVSS: 2}, store.AssetInfo, true},
		{"versionless without a score is undecidable", "", Candidate{CVSS: -1}, store.AssetAssess, true},
		// versioned
		{"in range", "10.2.1", Candidate{CVSS: 5, Ranges: rng("10.0.0", "10.3.0")}, store.AssetAffected, true},
		{"in range, low severity still affected", "1.0", Candidate{CVSS: 1, Ranges: rng("1.0", "2.0")}, store.AssetAffected, true},
		{"at excluded end is out", "10.3.0", Candidate{CVSS: 9.9, Ranges: rng("10.0.0", "10.3.0")}, "", false},
		{"out of range, not listed", "9.9", Candidate{CVSS: 9.9, Ranges: rng("10.0.0", "10.3.0")}, "", false},
		{"in the second of two ranges", "2.5", Candidate{CVSS: 5, Ranges: []Range{{EndExcl: "1.0"}, {StartIncl: "2.0", EndIncl: "3.0"}}}, store.AssetAffected, true},
		{"exact version equal", "4.1", Candidate{CVSS: 5, Ranges: []Range{{Exact: "4.1"}}}, store.AssetAffected, true},
		{"exact version different", "4.2", Candidate{CVSS: 5, Ranges: []Range{{Exact: "4.1"}}}, "", false},
		{"wildcard without bounds is every version", "7.7", Candidate{CVSS: 5, Ranges: []Range{{}}}, store.AssetAffected, true},
		{"KEV without range data, version known", "7.7", Candidate{KEV: true, CVSS: -1}, store.AssetAffected, true},
		// undecidable cases resolve to assess
		{"asset version unparseable", "R12 patch 3", Candidate{CVSS: 5, Ranges: rng("1", "2")}, store.AssetAssess, true},
		{"patch suffix is not a pre-release", "2.4.6-p3", Candidate{CVSS: 5, Ranges: rng("2.4.6", "2.4.7")}, store.AssetAssess, true},
		{"packaging revision is not a pre-release", "1.24.0-2", Candidate{CVSS: 5, Ranges: rng("1.24.0", "1.24.1")}, store.AssetAssess, true},
		{"real pre-release stays comparable", "2.4.7-rc1", Candidate{CVSS: 5, Ranges: rng("2.4.6", "2.4.7")}, store.AssetAffected, true},
		{"asset version unparseable even with KEV", "build-xyz", Candidate{KEV: true, CVSS: -1}, store.AssetAssess, true},
		{"range bound unparseable", "10.2", Candidate{CVSS: 5, Ranges: []Range{{StartIncl: "10.0", EndExcl: "10.3p2"}}}, store.AssetAssess, true},
		{"range unreadable", "10.2", Candidate{CVSS: 5, Ranges: []Range{{Bad: true}}}, store.AssetAssess, true},
		{"no range data and not KEV", "10.2", Candidate{CVSS: 9.9}, store.AssetAssess, true},
		{"exact criteria is not applicable", "10.2", Candidate{CVSS: 5, Ranges: []Range{{Exact: "-"}}}, store.AssetAssess, true},
		{"exact with an update level", "10.2", Candidate{CVSS: 5, Ranges: []Range{{Exact: "10.2", Update: "beta1"}}}, store.AssetAssess, true},
		{"fuzzy KEV match, version in no range", "1.0", Candidate{KEV: true, Fuzzy: true, CVSS: -1}, store.AssetAssess, true},
		{"fuzzy KEV match, versionless", "", Candidate{KEV: true, Fuzzy: true, CVSS: -1}, store.AssetAssess, true},
		{"one range unreadable, none in", "10.2", Candidate{CVSS: 5, Ranges: []Range{{EndExcl: "1.0"}, {Bad: true}}}, store.AssetAssess, true},
		{"one range in wins over an unreadable one", "10.2", Candidate{CVSS: 5, Ranges: []Range{{Bad: true}, {StartIncl: "10.0"}}}, store.AssetAffected, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, listed := Decide(tc.version, tc.c)
			if listed != tc.listed || res.State != tc.state {
				t.Fatalf("got state %q listed %v, want %q %v (%s)", res.State, listed, tc.state, tc.listed, res.Reason)
			}
			if listed && res.Reason == "" {
				t.Error("no reason")
			}
		})
	}
}

func TestSeverity(t *testing.T) {
	for cvss, want := range map[float64]string{9.0: "CRITICAL", 8.9: "HIGH", 7.0: "HIGH", 6.9: "MEDIUM", 0.1: "LOW", -1: "UNKNOWN"} {
		if got := Severity(cvss); got != want {
			t.Errorf("Severity(%v) = %s, want %s", cvss, got, want)
		}
	}
}

func TestKEVMatch(t *testing.T) {
	a := store.AssetRow{CPEVendor: "fortinet", CPEProduct: "fortios"}
	for _, tc := range []struct {
		vendor, product string
		exact, fuzzy    bool
	}{
		{"Fortinet", "FortiOS", true, false},
		{"FORTINET", "forti-os", true, false},
		{"Fortinet", "FortiOS and FortiProxy", false, true},
		{"Fortinet Inc", "FortiOS", false, true},
		{"Fortinet", "FortiWeb", false, false},
		{"Cisco", "FortiOS", false, false},
		{"", "", false, false},
	} {
		exact, fuzzy := KEVMatch(a, tc.vendor, tc.product)
		if exact != tc.exact || fuzzy != tc.fuzzy {
			t.Errorf("%q/%q: exact %v fuzzy %v, want %v %v", tc.vendor, tc.product, exact, fuzzy, tc.exact, tc.fuzzy)
		}
	}
	// the override replaces the CPE names
	o := store.AssetRow{CPEVendor: "x", CPEProduct: "y", KEVVendor: "Palo Alto Networks", KEVProduct: "PAN-OS"}
	if exact, _ := KEVMatch(o, "Palo Alto Networks", "PAN-OS"); !exact {
		t.Error("override did not match")
	}
}

func TestFindingsMergeKEVAndNVD(t *testing.T) {
	kev := []store.KEVRow{
		{CVE: "CVE-2026-0001", Vendor: "Acme", Product: "Gate"},      // also in NVD: NVD decides
		{CVE: "CVE-2026-0002", Vendor: "Acme", Product: "Gate"},      // KEV only
		{CVE: "CVE-2026-0003", Vendor: "Acme", Product: "Gate Plus"}, // fuzzy
		{CVE: "CVE-2026-0004", Vendor: "Other", Product: "Thing"},    // unrelated
	}
	nvd := []store.NVDRow{
		{CVE: "CVE-2026-0001", CVSS: 5, Configs: `[{"se":"2.0","ei":"3.0"}]`},
		{CVE: "CVE-2026-0010", CVSS: 9.1, Configs: `[]`},
		{CVE: "CVE-2026-0011", CVSS: 7.5, Configs: `not json`},
	}
	a := store.AssetRow{ID: "gw", CPEVendor: "acme", CPEProduct: "gate", VersionSource: "none"}
	got := map[string]store.AssetFinding{}
	for _, f := range Findings(a, kev, nvd) {
		got[f.VulnID+"/"+f.Source] = f
	}
	want := map[string]string{
		"CVE-2026-0001/nvd": store.AssetAssess, // versionless + KEV
		"CVE-2026-0002/kev": store.AssetAssess,
		"CVE-2026-0003/kev": store.AssetAssess,
		"CVE-2026-0010/nvd": store.AssetAssess, // critical
		"CVE-2026-0011/nvd": store.AssetInfo,   // high, versionless
	}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for k, st := range want {
		if got[k].State != st {
			t.Errorf("%s: %q, want %q", k, got[k].State, st)
		}
	}
	if !got["CVE-2026-0001/nvd"].KEV {
		t.Error("the NVD row of a KEV CVE has no KEV flag")
	}

	// the same with a known version: 5.0 is out of the range of CVE-2026-0001
	a.Version, a.VersionSource = "5.0", "config"
	got = map[string]store.AssetFinding{}
	for _, f := range Findings(a, kev, nvd) {
		got[f.VulnID+"/"+f.Source] = f
	}
	if _, ok := got["CVE-2026-0001/nvd"]; ok {
		t.Error("CVE out of range is listed")
	}
	if _, ok := got["CVE-2026-0001/kev"]; ok {
		t.Error("the KEV row of a CVE that NVD ranged out is listed")
	}
	if got["CVE-2026-0002/kev"].State != store.AssetAffected {
		t.Errorf("KEV-only with version: %q", got["CVE-2026-0002/kev"].State)
	}
	if got["CVE-2026-0010/nvd"].State != store.AssetAssess { // no range data
		t.Errorf("no ranges: %q", got["CVE-2026-0010/nvd"].State)
	}
	if got["CVE-2026-0011/nvd"].State != store.AssetAssess { // unreadable cache entry
		t.Errorf("bad cache entry: %q", got["CVE-2026-0011/nvd"].State)
	}
}
