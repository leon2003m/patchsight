package assetfeed

import (
	"context"
	"testing"

	"patchsight/internal/store"
)

// A suggested fixed version must not be in any affected range of the CVE, over all mapped products.
func TestThirdPartyFixedVersionIsNotAffected(t *testing.T) {
	const a, b = "a:v:a", "a:v:b"
	rng := func(cve, configs string) store.NVDRow { return store.NVDRow{CVE: cve, CVSS: 7.5, Configs: configs} }
	nvd := map[string][]store.NVDRow{
		a: {
			rng("CVE-1", `[{"si":"1.0","ee":"1.1"},{"si":"1.1","ee":"1.2"}]`), // the first end is in the next range
			rng("CVE-2", `[{"si":"1.0","ee":"1.1"},{"si":"1.1","ei":"1.5"}]`), // no known end
			rng("CVE-3", `[{"si":"1.0","ee":"1.1"},{"si":"1.3","ee":"1.4"}]`), // the gap is a fix
			rng("CVE-4", `[{"si":"1.0","ee":"1.1"}]`),                         // the other product still has 1.1
		},
		b: {rng("CVE-4", `[{"si":"1.1","ee":"1.3"}]`)},
	}
	r := &Runner{}
	fs, err := r.thirdPartyFindings(context.Background(), []store.ThirdPartyMatch{{Host: "h", Name: "p", Version: "1.0-1", Upstream: "1.0", CPEs: []string{a, b}}}, nil, nvd)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"CVE-1": "1.2", "CVE-2": "", "CVE-3": "1.1", "CVE-4": "1.3"}
	if len(fs) != len(want) {
		t.Fatalf("findings: %+v", fs)
	}
	for _, f := range fs {
		if f.Status != "affected" || f.FixedVersion != want[f.VulnID] {
			t.Errorf("%s: status %q fixed %q, want affected %q", f.VulnID, f.Status, f.FixedVersion, want[f.VulnID])
		}
	}
}
