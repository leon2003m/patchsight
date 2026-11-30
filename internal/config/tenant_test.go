package config

import (
	"slices"
	"strings"
	"testing"
)

const tenantBase = "kill_switch_path = \"/k\"\n"

func TestNoTenantBlockGivesImplicitDefault(t *testing.T) {
	c, err := Load(write(t, tenantBase+"viewer_group = \"v\"\nadmin_group = \"a\"\n[zabbix]\nhost_groups = [\"Linux\"]"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Tenants) != 0 {
		t.Fatalf("no block must stay empty: %+v", c.Tenants)
	}
	ts := c.EffectiveTenants()
	if len(ts) != 1 || ts[0].ID != DefaultTenantID || ts[0].ViewerGroup != "v" || ts[0].AdminGroup != "a" || len(ts[0].HostGroups) != 0 {
		t.Fatalf("implicit tenant: %+v", ts)
	}
}

func TestTenantBlocksLoad(t *testing.T) {
	c, err := Load(write(t, tenantBase+`
[[tenant]]
id = "acme"
name = "ACME GmbH"
host_groups = ["ACME/Linux", "ACME/Windows"]
viewer_group = "pw-acme-viewer"
notify = ["rocketchat:acme"]

[[tenant]]
id = "beta-1"
source = "default"
host_groups = ["Beta"]

[[notify.target]]
name = "rocketchat:acme"
kind = "rocketchat"
webhook_file = "/run/secrets/acme-hook"
`))
	if err != nil {
		t.Fatal(err)
	}
	ts := c.EffectiveTenants()
	if len(ts) != 2 || ts[0].ID != "acme" || !slices.Equal(ts[0].HostGroups, []string{"ACME/Linux", "ACME/Windows"}) || ts[1].ID != "beta-1" {
		t.Fatalf("%+v", ts)
	}
}

func TestTenantValidationErrors(t *testing.T) {
	ok := "[[tenant]]\nid = \"acme\"\nhost_groups = [\"A\"]\n"
	for name, tc := range map[string]struct{ in, want string }{
		"missing id":       {"[[tenant]]\nhost_groups = [\"A\"]", "id must match"},
		"upper case id":    {"[[tenant]]\nid = \"Acme\"\nhost_groups = [\"A\"]", "id must match"},
		"unsafe id":        {"[[tenant]]\nid = \"a/b\"\nhost_groups = [\"A\"]", "id must match"},
		"too long id":      {"[[tenant]]\nid = \"" + strings.Repeat("a", 33) + "\"\nhost_groups = [\"A\"]", "id must match"},
		"reserved default": {"[[tenant]]\nid = \"default\"\nhost_groups = [\"A\"]", "reserved"},
		"duplicate id":     {ok + ok, "used twice"},
		"no host groups":   {"[[tenant]]\nid = \"acme\"", "host_groups is required"},
		"empty group":      {"[[tenant]]\nid = \"acme\"\nhost_groups = [\" \"]", "empty or invalid"},
		"unknown source":   {"[[tenant]]\nid = \"acme\"\nsource = \"other\"\nhost_groups = [\"A\"]", "source"},
	} {
		_, err := Load(write(t, tenantBase+tc.in))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
}
