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
