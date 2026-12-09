package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKnownReposConfig(t *testing.T) {
	c, err := Load(write(t, slaBase))
	if err != nil {
		t.Fatal(err)
	}
	set, err := c.KnownRepos.Set()
	if err != nil || set.Match("", "", "download.docker.com/linux/debian bookworm") == nil {
		t.Fatalf("built-in list: %v", err)
	}
	f := filepath.Join(t.TempDir(), "k.toml")
	if err := os.WriteFile(f, []byte("[[source]]\nid = \"acme\"\nname = \"Acme\"\nrepo_hosts = [\"apt.acme.example\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err = Load(write(t, slaBase+"[known_repos]\nfile = \""+f+"\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	set, _ = c.KnownRepos.Set()
	if set.Match("", "", "apt.acme.example/x stable") == nil || set.Match("", "", "repo.zabbix.com/x bookworm") == nil {
		t.Error("local file must add to the built-in list")
	}
	// a bad or missing file stops the start
	_, err = Load(write(t, slaBase+"[known_repos]\nfile = \"/nonexistent/known.toml\"\n"))
	if err == nil || !strings.Contains(err.Error(), "known_repos") {
		t.Errorf("missing file: %v", err)
	}
}
