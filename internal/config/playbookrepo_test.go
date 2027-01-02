package config

import (
	"strings"
	"testing"
)

// prCfg builds a config with a [playbook_repo] block; the lines replace the
// defaults of the same key.
func prCfg(overrides map[string]string) string {
	kv := map[string]string{
		"enabled": "true", "api_url": `"https://git.example.org"`, "repo": `"org/playbooks"`,
	}
	for k, v := range overrides {
		if v == "" {
			delete(kv, k)
		} else {
			kv[k] = v
		}
	}
	var b strings.Builder
	b.WriteString("kill_switch_path = \"/k\"\n[playbook_repo]\n")
	for k, v := range kv {
		b.WriteString(k + " = " + v + "\n")
	}
	return b.String()
}

func TestPlaybookRepoConfig(t *testing.T) {
	c, err := Load(write(t, "kill_switch_path = \"/k\""))
	if err != nil || c.PlaybookRepo.Enabled {
		t.Fatalf("default must be off: %v", err)
	}
	c, err = Load(write(t, prCfg(nil)))
	if err != nil {
		t.Fatal(err)
	}
	p := c.PlaybookRepo
	if p.Branch != "main" || p.Dir != "playbooks" || p.Refresh.Hours() != 1 {
		t.Errorf("defaults: %+v", p)
	}
	if _, err := Load(write(t, prCfg(map[string]string{"api_url": `"http://git.example.org"`, "allow_http": "true"}))); err != nil {
		t.Errorf("lab override: %v", err)
	}
	if _, err := Load(write(t, prCfg(map[string]string{"branch": `"release/1.0"`, "dir": `"ops/playbooks"`, "refresh": `"30m"`, "token_file": `"/t"`}))); err != nil {
		t.Errorf("valid values: %v", err)
	}
	for name, o := range map[string]map[string]string{
		"no url":        {"api_url": ""},
		"http":          {"api_url": `"http://git.example.org"`},
		"credentials":   {"api_url": `"https://u:p@git.example.org"`},
		"query":         {"api_url": `"https://git.example.org/?x=1"`},
		"no repo":       {"repo": ""},
		"bad repo":      {"repo": `"x"`},
		"repo dotdot":   {"repo": `"org/.."`},
		"bad branch":    {"branch": `"../x"`},
		"bad dir":       {"dir": `"/etc"`},
		"dir dotdot":    {"dir": `"a/../b"`},
		"refresh small": {"refresh": `"1s"`},
		"refresh large": {"refresh": `"48h"`},
		"unknown key":   {"foo": "1"},
	} {
		if _, err := Load(write(t, prCfg(o))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// disabled: nothing is validated
	if _, err := Load(write(t, "kill_switch_path = \"/k\"\n[playbook_repo]\nenabled = false\nrepo = \"x\"\n")); err != nil {
		t.Errorf("disabled block must not be validated: %v", err)
	}
}

func TestNewFixKindsInCatalog(t *testing.T) {
	for _, fix := range []string{"reboot", "package_remove"} {
		in := "kill_switch_path = \"/k\"\n[semaphore.templates.x]\nfixes = \"" + fix + "\"\nsemaphore_template_id = 3\nplaybook = \"a.yml\"\n"
		if _, err := Load(write(t, in)); err != nil {
			t.Errorf("%s: %v", fix, err)
		}
	}
}
