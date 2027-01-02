package config

import (
	"strings"
	"testing"
)

const gitRepoBase = "kill_switch_path = \"/k\"\n[playbook_repo]\nenabled = true\napi_url = \"https://git.example\"\nrepo = \"ops/ansible\"\n"

func TestUpdateCoverageGitConfig(t *testing.T) {
	c, err := Load(write(t, gitRepoBase+"[update_coverage]\nenabled = true\ngit_inventories = [\"inventories/prod.ini\", \"inventories/x.yml\"]\ngit_limit = \"pve:!left\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if u := c.UpdateCoverage; len(u.GitInventories) != 2 || u.GitLimit != "pve:!left" {
		t.Errorf("%+v", u)
	}
	for name, tc := range map[string]struct{ in, want string }{
		"two sources": {updCovBase + gitRepoBase[len("kill_switch_path = \"/k\"\n"):] + "[update_coverage]\nenabled = true\ntemplate_id = 3\ngit_inventories = [\"a.ini\"]", "two sources"},
		"no source":   {gitRepoBase + "[update_coverage]\nenabled = true", "needs a source"},
		"no repo":     {"kill_switch_path = \"/k\"\n[update_coverage]\nenabled = true\ngit_inventories = [\"a.ini\"]", "playbook_repo"},
		"limit alone": {gitRepoBase + "[update_coverage]\nenabled = true\ngit_limit = \"pve\"", "git_inventories"},
		"bad path":    {gitRepoBase + "[update_coverage]\nenabled = true\ngit_inventories = [\"../x.ini\"]", "relative file paths"},
		"abs path":    {gitRepoBase + "[update_coverage]\nenabled = true\ngit_inventories = [\"/x.ini\"]", "relative file paths"},
		"bad limit":   {gitRepoBase + "[update_coverage]\nenabled = true\ngit_inventories = [\"a.ini\"]\ngit_limit = \"web*\"", "git_limit"},
		"file_url":    {gitRepoBase + "[update_coverage]\nenabled = true\ngit_inventories = [\"a.ini\"]\nfile_url = \"https://g/{path}\"", "Semaphore source"},
	} {
		if _, err := Load(write(t, tc.in)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}

func TestSemaphoreCoverageStillNeedsSemaphore(t *testing.T) {
	_, err := Load(write(t, "kill_switch_path = \"/k\"\n[update_coverage]\nenabled = true\ntemplate_id = 2"))
	if err == nil || !strings.Contains(err.Error(), "semaphore.url") {
		t.Fatal(err)
	}
}

func TestCatalogWithoutSemaphoreTemplateID(t *testing.T) {
	cat := "[semaphore.templates.os_update]\nfixes = \"os_update\"\nplaybook = \"playbooks/os-update.yml\"\n"
	if _, err := Load(write(t, gitRepoBase+cat)); err != nil {
		t.Fatalf("repo-only catalog entry rejected: %v", err)
	}
	if _, err := Load(write(t, "kill_switch_path = \"/k\"\n"+cat)); err == nil {
		t.Fatal("entry without template id accepted although no repository is configured")
	}
}
