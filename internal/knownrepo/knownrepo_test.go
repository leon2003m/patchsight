package knownrepo

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func id(s *Source) string {
	if s == nil {
		return ""
	}
	return s.ID
}

func TestDefaultDeb(t *testing.T) {
	s := Default()
	cases := []struct{ name, o, l, repo, want string }{
		{"docker-ce", "Docker", "Docker CE", "download.docker.com/linux/debian bookworm", "docker"},
		{"containerd.io", ".", "", "download.docker.com/linux/ubuntu noble", "docker"},
		{"grafana", ".", "", "apt.grafana.com stable", "grafana"},
		{"postgresql-16", "apt.postgresql.org", "PostgreSQL for Debian/Ubuntu repository", "apt.postgresql.org/pub/repos/apt bookworm-pgdg", "postgresql-pgdg"},
		{"zabbix-agent2", "Zabbix", "", "repo.zabbix.com/zabbix/7.0/debian bookworm", "zabbix"},
		// the repository decides when reported: a repository that only calls itself Docker is unknown
		{"docker-ce", "Docker", "Docker CE", "evil.example.org/docker bookworm", ""},
		{"foo", "Acme", "", "apt.acme.example/deb stable", ""},
		// the repository host is right, the package is not in the list
		{"curl", "Docker", "", "download.docker.com/linux/debian bookworm", ""},
		// a host that only starts like the entry must not match
		{"docker-ce", "", "", "download.docker.com.evil.net/x bookworm", ""},
		// no repository reported (older agent): the origin decides
		{"zabbix-server-mysql", "Zabbix", "", "", "zabbix"},
		{"foo", "dpkg-status", "", "", ""},
	}
	for _, c := range cases {
		if got := id(s.MatchPackage(c.name, c.o, c.l, c.repo)); got != c.want {
			t.Errorf("%s %q %q %q = %q, want %q", c.name, c.o, c.l, c.repo, got, c.want)
		}
	}
}

func TestDefaultRPM(t *testing.T) {
	s := Default()
	cases := []struct{ name, vendor, want string }{
		{"docker-ce", "Docker-Inc.", "docker"},
		{"grafana", "Grafana-Labs", "grafana"},
		{"postgresql16-server", "PostgreSQL-Global-Development-Group", "postgresql-pgdg"},
		{"zabbix-agent2", "Zabbix-SIA", "zabbix"},
		{"something", "unknown-vendor", ""},
		{"docker-ce", "unknown-vendor", ""},
	}
	for _, c := range cases {
		if got := id(s.MatchPackage(c.name, c.vendor, "", "")); got != c.want {
			t.Errorf("%s %q = %q, want %q", c.name, c.vendor, got, c.want)
		}
	}
}

func TestNilSetAndLabel(t *testing.T) {
	var s *Set
	if s.Match("Docker", "", "") != nil || s.MatchPackage("a", "b", "c", "d") != nil || s.Sources() != nil {
		t.Fatal("nil set must match nothing")
	}
	if got := Default().Match("Docker", "", "").Label(); got != "known source: Docker, tracked" {
		t.Fatal(got)
	}
}

func write(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "k.toml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLocalFileOverride(t *testing.T) {
	s, err := Load(write(t, `
[[source]]
id = "acme"
name = "Acme"
repo_hosts = ["apt.acme.example/deb"]
packages = ["acme-*"]
advisory = "https://acme.example/security"

[[source]]
id = "zabbix"
name = "Zabbix (local)"
repo_hosts = ["zbx.internal.example"]

[[source]]
id = "docker"
disabled = true
`))
	if err != nil {
		t.Fatal(err)
	}
	if id(s.MatchPackage("acme-tool", "x", "", "apt.acme.example/deb stable")) != "acme" {
		t.Error("added entry does not match")
	}
	if s.MatchPackage("other", "x", "", "apt.acme.example/deb stable") != nil {
		t.Error("package list ignored")
	}
	if s.MatchPackage("acme-tool", "x", "", "apt.acme.example/debian stable") != nil {
		t.Error("path prefix must end at a segment")
	}
	if m := s.Match("", "", "zbx.internal.example/z bookworm"); m == nil || m.Name != "Zabbix (local)" {
		t.Error("override did not replace")
	}
	if s.Match("", "", "repo.zabbix.com/zabbix bookworm") != nil {
		t.Error("replaced entry keeps old rules")
	}
	if s.Match("Docker", "", "download.docker.com/linux/debian bookworm") != nil {
		t.Error("disabled entry still matches")
	}
	if s.Match("", "", "apt.grafana.com stable") == nil {
		t.Error("untouched default lost")
	}
}

func TestLocalFileErrors(t *testing.T) {
	for name, body := range map[string]string{
		"no rule":   "[[source]]\nid=\"a\"\nname=\"A\"\n",
		"bad id":    "[[source]]\nid=\"A B\"\nname=\"A\"\norigins=[\"x\"]\n",
		"bad host":  "[[source]]\nid=\"a\"\nname=\"A\"\nrepo_hosts=[\"https://x\"]\n",
		"bad advis": "[[source]]\nid=\"a\"\nname=\"A\"\norigins=[\"x\"]\nadvisory=\"http://x\"\n",
		"bad glob":  "[[source]]\nid=\"a\"\nname=\"A\"\norigins=[\"x\"]\npackages=[\"a*b\"]\n",
		"unknown":   "[[source]]\nid=\"a\"\nname=\"A\"\norigins=[\"x\"]\ncovered=true\n",
		"not toml":  "[[[",
	} {
		if _, err := Load(write(t, body)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.toml")); err == nil || !strings.Contains(err.Error(), "known_repos") {
		t.Error("missing file must be an error")
	}
	if s, err := Load(""); err != nil || len(s.Sources()) < 4 {
		t.Error("empty path = defaults")
	}
}
