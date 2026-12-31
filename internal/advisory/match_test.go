package advisory

import (
	"testing"

	"patchsight/internal/store"
)

func TestMatchAppPatchedVersion(t *testing.T) {
	const finding, review, none = "finding", "review", "none"
	one := func(rng, patched string) []store.AdvisoryVuln {
		return []store.AdvisoryVuln{{Range: rng, Patched: patched}}
	}
	for _, c := range []struct {
		name, ver string
		vulns     []store.AdvisoryVuln
		want      string
	}{
		{"range wider than its fix, at the fix", "10.0.28", one(">= 9.2.0, < 11.0.0", "10.0.28"), none},
		{"range wider than its fix, later on the branch", "10.0.30", one(">= 9.2.0, < 11.0.0", "10.0.28"), none},
		{"below the fix", "10.0.27", one(">= 9.2.0, < 11.0.0", "10.0.28"), finding},
		{"pre-release of the fix", "10.0.28-rc1", one(">= 9.2.0, < 11.0.0", "10.0.28"), finding},
		{"in range, fix only on an older branch", "10.0.1", one("< 10.0.3", "9.5.13"), finding},
		{"in range, newer branch than the fix", "10.1.0", one(">= 9.2.0, < 11.0.0", "10.0.28"), finding},
		{"several patched versions", "11.0.1", one(">= 9.2.0, < 11.0.2", "10.0.23, 11.0.5"), finding},
		{"no patched version", "10.0.28", one(">= 9.2.0, < 11.0.0", ""), finding},
		{"several range entries", "10.0.28", []store.AdvisoryVuln{
			{Range: ">= 9.2.0, < 11.0.0", Patched: "10.0.28"}, {Range: ">= 11.0.0, < 11.0.5", Patched: "11.0.5"}}, finding},
		{"unusable range, above the fix on another branch", "10.0.11", one("all", "9.5.0"), review},
		{"unusable range, above the fix on its branch", "9.5.3", one("all", "9.5.0"), none},
		{"unusable range, below the fix", "9.4.0", one("all", "9.5.0"), review},
		{"unusable range, several patched versions", "10.0.11", one("all", "9.5.0, 10.0.1"), review},
		{"unusable range, no patched version", "10.0.11", one("all", ""), review},
		{"outside a usable range", "8.0.0", one(">= 9.2.0, < 11.0.0", "10.0.28"), none},
		{"patch suffix is not a pre-release", "10.0.28-p3", one(">= 9.2.0, < 10.0.29", "10.0.29"), review},
		{"packaging revision is not a pre-release", "10.0.28-2", one(">= 9.2.0, < 10.0.29", "10.0.29"), review},
	} {
		adv := store.Advisory{GHSA: "GHSA-aaaa-bbbb-cccc", Vulns: c.vulns}
		fs, rs := MatchApp(store.AppInstance{Host: "h", Name: "a/b", Version: c.ver}, []store.Advisory{adv})
		got := none
		switch {
		case len(fs) > 0:
			got = finding
		case len(rs) > 0:
			got = review
		}
		if got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}
