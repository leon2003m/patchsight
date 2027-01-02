package config

import (
	"testing"
	"time"
)

func TestArchConfig(t *testing.T) {
	c, err := Load(write(t, `kill_switch_path = "/k"`))
	if err != nil || c.Arch.URL != "" || c.Arch.Refresh.Duration != 24*time.Hour {
		t.Fatalf("default (off): %+v %v", c.Arch, err)
	}
	c, err = Load(write(t, "kill_switch_path = \"/k\"\n[arch]\nurl = \"https://security.archlinux.org/issues/all.json\"\nrefresh = \"6h\""))
	if err != nil || c.Arch.URL == "" || c.Arch.Refresh.Duration != 6*time.Hour {
		t.Fatalf("set: %+v %v", c.Arch, err)
	}
	if _, err := Load(write(t, "kill_switch_path = \"/k\"\n[arch]\nurl = \"http://lab.example/all.json\"\nallow_http = true")); err != nil {
		t.Errorf("lab override: %v", err)
	}
	for name, in := range map[string]string{
		"http":          "[arch]\nurl = \"http://d.example/j\"",
		"credentials":   "[arch]\nurl = \"https://u:p@d.example/j\"",
		"not a url":     "[arch]\nurl = \"javascript:alert(1)\"",
		"refresh small": "[arch]\nrefresh = \"1m\"",
		"refresh large": "[arch]\nrefresh = \"1000h\"",
		"unknown key":   "[arch]\nfeed = \"https://d.example\"",
	} {
		if _, err := Load(write(t, "kill_switch_path = \"/k\"\n"+in)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}
