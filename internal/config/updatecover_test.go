package config

import (
	"strings"
	"testing"
)

const updCovBase = "kill_switch_path = \"/k\"\n[semaphore]\nurl = \"https://s\"\nproject_id = 1\nstatus_token_file = \"/t\"\n"

func TestUpdateCoverageConfig(t *testing.T) {
	c, err := Load(write(t, "kill_switch_path = \"/k\""))
	if err != nil || c.UpdateCoverage.Enabled {
		t.Fatalf("default must be off: %v", err)
	}
	c, err = Load(write(t, updCovBase+"[update_coverage]\nenabled = true\ntemplate_id = 4\nfile_url = \"https://git.example/raw/{path}\"\nignore = [\"x\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.UpdateCoverage.Refresh.Hours() != 1 || c.UpdateCoverage.TemplateID != 4 {
		t.Errorf("%+v", c.UpdateCoverage)
	}
	for name, in := range map[string]string{
		"no template":       updCovBase + "[update_coverage]\nenabled = true",
		"refresh too small": updCovBase + "[update_coverage]\nenabled = true\ntemplate_id = 1\nrefresh = \"1s\"",
		"no placeholder":    updCovBase + "[update_coverage]\nenabled = true\ntemplate_id = 1\nfile_url = \"https://g/raw\"",
		"http url":          updCovBase + "[update_coverage]\nenabled = true\ntemplate_id = 1\nfile_url = \"http://g/{path}\"",
		"token without url": updCovBase + "[update_coverage]\nenabled = true\ntemplate_id = 1\nfile_token_file = \"/x\"",
		"bad ignore":        updCovBase + "[update_coverage]\nenabled = true\ntemplate_id = 1\nignore = [\"a b\"]",
		"no semaphore":      "kill_switch_path = \"/k\"\n[update_coverage]\nenabled = true\ntemplate_id = 1",
		"unknown key":       updCovBase + "[update_coverage]\nenabled = true\ntemplate_id = 1\nfoo = 1",
	} {
		if _, err := Load(write(t, in)); err == nil {
			t.Errorf("%s: accepted", name)
		} else if !strings.Contains(err.Error(), "config") && !strings.Contains(err.Error(), "update_coverage") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
