package config

import "testing"

func TestLoadInventoryThirdPartyRepos(t *testing.T) {
	const base = "kill_switch_path = \"/k\"\n"
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"", false},
		{"[inventory]\nthird_party_repos = true\n", true},
		{"[inventory]\nthird_party_repos = false\n", false},
	} {
		c, err := Load(write(t, base+tc.in))
		if err != nil {
			t.Fatalf("%q: %v", tc.in, err)
		}
		if c.Inventory.ThirdPartyRepos != tc.want {
			t.Errorf("%q: %v, want %v", tc.in, c.Inventory.ThirdPartyRepos, tc.want)
		}
	}
}
