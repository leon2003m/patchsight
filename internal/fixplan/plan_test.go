package fixplan

import (
	"testing"

	"patchsight/internal/store"
)

// The command names the architecture of a foreign upgrade, so apt does not pick the native package.
func TestCommandNamesForeignArch(t *testing.T) {
	targets := []store.ProposalTarget{{VulnID: "CVE-1", Pkg: "libfoo", Installed: "1", FixedVersion: "2", Severity: "HIGH"}}
	for _, tc := range []struct {
		names []string
		want  string
	}{
		{[]string{"libfoo:i386"}, "apt-get update && apt-get install --only-upgrade libfoo:i386"},
		{[]string{"libfoo", "libfoo:i386"}, "apt-get update && apt-get install --only-upgrade libfoo libfoo:i386"},
		{nil, "apt-get update && apt-get install --only-upgrade libfoo"},
	} {
		apt := &store.HostApt{Usable: true, Candidates: map[string]string{"libfoo": "2"}}
		if tc.names != nil {
			apt.ForeignNames = map[string][]string{"libfoo": tc.names}
		}
		p := BuildWith(targets, nil, Opts{Apt: apt})
		if p.Command != tc.want || !p.Groups[0].Upgrades[0].Clear {
			t.Errorf("%v: %q clear=%v", tc.names, p.Command, p.Groups[0].Upgrades[0].Clear)
		}
	}
}
