package config

import (
	"testing"
	"time"
)

func TestVEXConfig(t *testing.T) {
	c, err := Load(write(t, `kill_switch_path = "/k"`))
	if err != nil || c.VEX.Enabled || c.VEX.Refresh.Duration != 24*time.Hour || c.VEX.EPSSFloor != 0.10 ||
		len(c.VEX.Sources) != 2 || len(c.VEX.RepoURLs) != 1 {
		t.Fatalf("default (off): %+v %v", c.VEX, err)
	}
	const base = "kill_switch_path = \"/k\"\n[trivy]\nenabled = true\n[images]\nregistries = [\"reg.example:443\"]\n"
	c, err = Load(write(t, base+"[vex]\nenabled = true\nsources = [\"oci\"]\nrepo_urls = [\"https://vex.example/hub\"]\nrefresh = \"6h\"\nepss_floor = 0.2"))
	if err != nil || !c.VEX.Enabled || c.VEX.Refresh.Duration != 6*time.Hour || c.VEX.EPSSFloor != 0.2 || c.VEX.Sources[0] != "oci" {
		t.Fatalf("set: %+v %v", c.VEX, err)
	}
	if _, err := Load(write(t, base+"[vex]\nenabled = true\nrepo_urls = [\"http://lab.example/h\"]\nallow_http = true")); err != nil {
		t.Errorf("lab override: %v", err)
	}
	for name, in := range map[string]string{
		"needs trivy":      "kill_switch_path = \"/k\"\n[images]\nregistries = [\"r:443\"]\n[vex]\nenabled = true",
		"needs registries": "kill_switch_path = \"/k\"\n[trivy]\nenabled = true\n[vex]\nenabled = true",
		"bad source":       base + "[vex]\nsources = [\"file\"]",
		"http repo":        base + "[vex]\nrepo_urls = [\"http://x.example/h\"]",
		"credentials":      base + "[vex]\nrepo_urls = [\"https://u:p@x.example/h\"]",
		"empty url":        base + "[vex]\nrepo_urls = [\"\"]",
		"refresh small":    base + "[vex]\nrefresh = \"1m\"",
		"epss negative":    base + "[vex]\nepss_floor = -0.1",
		"epss over one":    base + "[vex]\nepss_floor = 1.5",
		"unknown key":      base + "[vex]\nurl = \"https://x.example\"",
	} {
		if _, err := Load(write(t, in)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}
