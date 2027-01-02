package mcpapi

import (
	"encoding/base64"
	"testing"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// list_vulns names the ecosystem of an OS package by the format of its host.
func TestListVulnsEcosystemPerHost(t *testing.T) {
	t.Parallel()
	var extra []extraHost
	want := map[string]string{"eco-deb": "deb", "eco-rpm": "rpm", "eco-apk": "apk"}
	for name, osID := range map[string]string{"eco-deb": "debian", "eco-rpm": "alma", "eco-apk": "alpine"} {
		extra = append(extra, extraHost{
			snap:     store.HostSnapshot{Name: name, TenantID: "a", OS: inventory.OS{ID: osID, Version: "9"}},
			findings: []store.Finding{{Pkg: "bash", Installed: "1", VulnID: "CVE-2026-7000", Severity: "HIGH", FixedVersion: "2", Status: "fixed"}},
		})
	}
	f := newFixtureWith(t, nil, extra)
	for host, eco := range want {
		var out ListVulnsOut
		f.call(t, uAll, "list_vulns", map[string]any{"host": host}, &out)
		if len(out.Vulns) != 1 || out.Vulns[0].Ecosystem != eco {
			t.Errorf("%s: %+v, want ecosystem %s", host, out.Vulns, eco)
		}
	}
}

// A cursor of the order before OS packages sorted as "os" is refused: resuming it would skip or
// repeat findings.
func TestFindingCursorVersion(t *testing.T) {
	t.Parallel()
	old := base64.RawURLEncoding.EncodeToString([]byte(`{"SevRank":3,"Ecosystem":"deb"}`))
	if _, err := decodeFindingCursor(old); err == nil {
		t.Error("a cursor without a version was accepted")
	}
	want := store.FindingCursor{SevRank: 3, Ecosystem: store.EcoOS}
	if got, err := decodeFindingCursor(encodeFindingCursor(want)); err != nil || got != want {
		t.Errorf("round trip: %+v %v", got, err)
	}
}
