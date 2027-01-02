package config

import (
	"testing"
	"time"
)

func TestVendorConfig(t *testing.T) {
	c, err := Load(write(t, `kill_switch_path = "/k"`))
	if err != nil || c.Vendor.DebianURL != "" || c.Vendor.RedHatURL != "" || c.Vendor.RedHatPerMinute != 20 || c.Vendor.Refresh.Duration != 24*time.Hour {
		t.Fatalf("default (off): %+v %v", c.Vendor, err)
	}
	c, err = Load(write(t, "kill_switch_path = \"/k\"\n[vendor]\ndebian_url = \"https://d.example/json\"\ndebian_releases = [\"bookworm\"]\nredhat_url = \"https://r.example/cve/\"\nredhat_per_minute = 5\nrefresh = \"6h\""))
	if err != nil || c.Vendor.DebianURL == "" || c.Vendor.RedHatPerMinute != 5 || c.Vendor.Refresh.Duration != 6*time.Hour || len(c.Vendor.DebianReleases) != 1 {
		t.Fatalf("set: %+v %v", c.Vendor, err)
	}
	if _, err := Load(write(t, "kill_switch_path = \"/k\"\n[vendor]\ndebian_url = \"http://lab.example/j\"\nallow_http = true")); err != nil {
		t.Errorf("lab override: %v", err)
	}
	for name, in := range map[string]string{
		"http debian":   "[vendor]\ndebian_url = \"http://d.example/j\"",
		"http redhat":   "[vendor]\nredhat_url = \"http://d.example/j\"",
		"credentials":   "[vendor]\nredhat_url = \"https://u:p@d.example/j\"",
		"query":         "[vendor]\nredhat_url = \"https://d.example/j?a=1\"",
		"bad release":   "[vendor]\ndebian_releases = [\"Book Worm\"]",
		"rate negative": "[vendor]\nredhat_per_minute = -1",
		"rate huge":     "[vendor]\nredhat_per_minute = 1000",
		"refresh small": "[vendor]\nrefresh = \"1m\"",
		"unknown key":   "[vendor]\nurl = \"https://d.example\"",
	} {
		if _, err := Load(write(t, "kill_switch_path = \"/k\"\n"+in)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}
