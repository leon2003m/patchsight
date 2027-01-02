package mcpapi

import (
	"testing"

	"patchsight/internal/proprank"
	"patchsight/internal/store"
)

// A nvd-cpe finding is a manual fix from the vendor repository, never a package update.
func TestVendorRepoRowIsManual(t *testing.T) {
	l := &store.ListedFinding{Finding: store.Finding{Host: "h", Ecosystem: store.EcoNVDCPE, Pkg: "grafana", Installed: "11.3.0",
		VulnID: "CVE-2026-5101", Severity: "HIGH", FixedVersion: "11.3.1"}}
	r := (&server{}).languageRow("h", &fixAcc{host: "h", loc: LocHostLanguage, fs: []*store.ListedFinding{l}}, store.FixCandidates{}, proprank.Signals{})
	if r.Action != ActionManual || r.FixClear || r.Note != "update from the vendor repo to >= 11.3.1" {
		t.Errorf("row: %+v", r)
	}
}
