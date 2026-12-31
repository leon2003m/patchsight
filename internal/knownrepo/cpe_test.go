package knownrepo

import "testing"

func TestMapping(t *testing.T) {
	set := Default()
	const repo = "apt.postgresql.org/pub/repos/apt trixie-pgdg"
	for name, want := range map[string]string{
		"postgresql-17":        "postgresql:postgresql",
		"postgresql-client-17": "postgresql:postgresql",
		"libpq5":               "postgresql:postgresql",
		"pgbouncer":            "pgbouncer:pgbouncer",
		// packaging and extension versions are not PostgreSQL releases
		"postgresql-common":     "",
		"postgresql-17-postgis": "",
		"postgresql-":           "",
		"pgbackrest":            "",
	} {
		src := set.MatchPackage(name, "apt.postgresql.org", "", repo)
		got := ""
		if src != nil {
			if m := src.Mapping(name); m != nil {
				got = m.Products[0]
			}
		}
		if got != want {
			t.Errorf("%s: product %q, want %q", name, got, want)
		}
	}
	d := set.MatchPackage("containerd.io", "Docker", "", "download.docker.com/linux/debian trixie")
	if d == nil || d.Mapping("containerd.io") == nil || d.Mapping("containerd.io").Partial == "" {
		t.Error("containerd.io must be mapped as partial (it ships runc)")
	}
}

// NVD data for these is too thin: they stay unmapped, so not covered.
func TestThinProductsUnmapped(t *testing.T) {
	for _, s := range Default().sources {
		for _, name := range []string{"alloy", "grafana-alloy", "loki", "promtail", "docker-ce-cli"} {
			if s.Mapping(name) != nil {
				t.Errorf("%s: mapped by %s", name, s.ID)
			}
		}
	}
}

func TestMappingValidation(t *testing.T) {
	for name, m := range map[string]CPEMap{
		"no product":     {Packages: []string{"a"}},
		"no package":     {Products: []string{"a:b"}},
		"bad product":    {Packages: []string{"a"}, Products: []string{"cpe:2.3:a:x:y"}},
		"star pattern":   {Packages: []string{"a*"}, Products: []string{"a:b"}},
		"leading digits": {Packages: []string{"#"}, Products: []string{"a:b"}},
	} {
		if _, err := Build([]Source{{ID: "x", Name: "X", Origins: []string{"X"}, CPE: []CPEMap{m}}}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
