package config

import "testing"

func TestFirmwareConfig(t *testing.T) {
	c, err := loadCryptoCfg(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if c.Firmware.Enabled || c.Firmware.AgentMaxAge.Hours() != 72 {
		t.Errorf("defaults: %+v", c.Firmware)
	}
	c, err = loadCryptoCfg(t, "[firmware]\nenabled = true\nagent_max_age = \"48h\"\n")
	if err != nil || !c.Firmware.Enabled || c.Firmware.AgentMaxAge.Hours() != 48 {
		t.Errorf("set: %+v %v", c, err)
	}
	for _, v := range []string{"1h", "800h"} {
		if _, err := loadCryptoCfg(t, "[firmware]\nagent_max_age = \""+v+"\"\n"); err == nil {
			t.Errorf("agent_max_age %s accepted", v)
		}
	}
}

func TestSandboxedConfig(t *testing.T) {
	c, err := loadCryptoCfg(t, "")
	if err != nil || c.Sandboxed.Enabled {
		t.Errorf("default must be off: %+v %v", c.Sandboxed, err)
	}
	c, err = loadCryptoCfg(t, "[sandboxed]\nenabled = true\n")
	if err != nil || !c.Sandboxed.Enabled {
		t.Errorf("set: %+v %v", c.Sandboxed, err)
	}
}

func TestFirmwareMatchCVEsConfig(t *testing.T) {
	c, err := loadCryptoCfg(t, "")
	if err != nil || c.Firmware.MatchCVEs {
		t.Fatalf("default must be off: %+v %v", c.Firmware, err)
	}
	if _, err := loadCryptoCfg(t, "[firmware]\nenabled = true\nmatch_cves = true\n"); err == nil {
		t.Error("match_cves without the NVD feed accepted")
	}
	if _, err := loadCryptoCfg(t, "[nvd]\nurl = \"https://services.nvd.nist.gov/rest/json/cves/2.0\"\n[firmware]\nmatch_cves = true\n"); err == nil {
		t.Error("match_cves without firmware.enabled accepted")
	}
	c, err = loadCryptoCfg(t, "[nvd]\nurl = \"https://services.nvd.nist.gov/rest/json/cves/2.0\"\n[firmware]\nenabled = true\nmatch_cves = true\n")
	if err != nil || !c.Firmware.MatchCVEs {
		t.Errorf("valid: %+v %v", c.Firmware, err)
	}
}
