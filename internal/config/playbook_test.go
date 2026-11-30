package config

import (
	"strings"
	"testing"

	"patchsight/internal/playbook"
)

const base = "kill_switch_path = \"/k\"\n"

func TestCatalogAnalysisOnlyNeedsNoAliasOrHMAC(t *testing.T) {
	c, err := Load(write(t, base+"[semaphore]\nurl = \"https://s\"\nproject_id = 3\nstatus_token_file = \"/t\"\n"+
		"[semaphore.templates.os_update]\nfixes = \"os_update\"\nsemaphore_template_id = 12\nplaybook = \"system-update.yml\"\n"+
		"[semaphore.templates.stop]\nfixes = \"disable_service\"\nsemaphore_template_id = 20\nplaybook = \"roles/x/disable.yml\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	es := c.PlaybookEntries()
	if len(es) != 2 || es[0] != (playbook.Entry{Name: "os_update", Fixes: "os_update", TemplateID: 12, Playbook: "system-update.yml"}) || es[1].Name != "stop" {
		t.Errorf("%+v", es)
	}
	// Analysis-only: nothing is startable through a catalog-only entry, and no secret is read.
	m, err := c.SemaphoreTemplates(false)
	if err != nil || len(m) != 0 {
		t.Errorf("%v %v", m, err)
	}
}

func TestCatalogWithAliasStillLoadsInAnalysisMode(t *testing.T) {
	c, err := Load(write(t, base+"[semaphore.templates.a]\nalias = \"abcdefgh\"\nhmac_secret_file = \"/h\"\n"+
		"fixes = \"os_update\"\nsemaphore_template_id = 1\nplaybook = \"p.yml\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if m, err := c.SemaphoreTemplates(false); err != nil || m["a"].Alias != "abcdefgh" || m["a"].HMACSecret.IsSet() {
		t.Errorf("%+v %v", m, err)
	}
}

func TestExistingTemplateConfigsLoadUnchanged(t *testing.T) {
	// no catalog fields at all
	c, err := Load(write(t, base+"[semaphore]\nenabled = true\nurl = \"https://s\"\nstatus_token_file = \"/t\"\nproject_id = 1\n"+
		"[semaphore.templates.os_update]\nalias = \"abcdefgh\"\nhmac_secret_file = \"/h\"\nallowed_vars = [\"target_host\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.PlaybookEntries()) != 0 {
		t.Error("an old template is not a catalog entry")
	}
}

func TestEnabledStillNeedsAliasAndHMAC(t *testing.T) {
	en := base + "[semaphore]\nenabled = true\nurl = \"https://s\"\nstatus_token_file = \"/t\"\nproject_id = 1\n"
	cat := "fixes = \"os_update\"\nsemaphore_template_id = 1\nplaybook = \"p.yml\"\n"
	for name, in := range map[string]string{
		"no alias":     en + "[semaphore.templates.a]\nhmac_secret_file = \"/h\"\n" + cat,
		"no hmac":      en + "[semaphore.templates.a]\nalias = \"abcdefgh\"\n" + cat,
		"alias in cat": en + "[semaphore.templates.a]\n" + cat,
	} {
		if _, err := Load(write(t, in)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestCatalogRejects(t *testing.T) {
	pre := base + "[semaphore.templates.a]\n"
	for name, in := range map[string]string{
		"bad fixes":       pre + "fixes = \"format_disk\"\nsemaphore_template_id = 1\nplaybook = \"p.yml\"",
		"fixes empty":     pre + "semaphore_template_id = 1\nplaybook = \"p.yml\"",
		"fixes case":      pre + "fixes = \"OS_UPDATE\"\nsemaphore_template_id = 1\nplaybook = \"p.yml\"",
		"id zero":         pre + "fixes = \"os_update\"\nplaybook = \"p.yml\"",
		"id negative":     pre + "fixes = \"os_update\"\nsemaphore_template_id = -4\nplaybook = \"p.yml\"",
		"playbook empty":  pre + "fixes = \"os_update\"\nsemaphore_template_id = 1",
		"playbook dotdot": pre + "fixes = \"os_update\"\nsemaphore_template_id = 1\nplaybook = \"../p.yml\"",
		"playbook abs":    pre + "fixes = \"os_update\"\nsemaphore_template_id = 1\nplaybook = \"/etc/p.yml\"",
		"playbook space":  pre + "fixes = \"os_update\"\nsemaphore_template_id = 1\nplaybook = \"a b.yml\"",
		"playbook shell":  pre + "fixes = \"os_update\"\nsemaphore_template_id = 1\nplaybook = \"a;rm.yml\"",
		"playbook long":   pre + "fixes = \"os_update\"\nsemaphore_template_id = 1\nplaybook = \"" + strings.Repeat("a", 201) + "\"",
		"only playbook":   pre + "playbook = \"p.yml\"",
		"id is string":    pre + "fixes = \"os_update\"\nsemaphore_template_id = \"1\"\nplaybook = \"p.yml\"",
	} {
		if _, err := Load(write(t, in)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	for _, f := range []string{"os_update", "stack_update", "disable_service", "ip_limit"} {
		if _, err := Load(write(t, pre+"fixes = \""+f+"\"\nsemaphore_template_id = 1\nplaybook = \"p.yml\"")); err != nil {
			t.Errorf("fixes %s: %v", f, err)
		}
	}
}
