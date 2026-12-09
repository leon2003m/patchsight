package config

import "testing"

func TestKmodConfig(t *testing.T) {
	c, err := loadCryptoCfg(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if c.Kmod.Enabled || c.Kmod.AgentMaxAge.Hours() != 48 {
		t.Errorf("defaults: %+v", c.Kmod)
	}
	c, err = loadCryptoCfg(t, "[kmod]\nenabled = true\nagent_max_age = \"24h\"\n")
	if err != nil || !c.Kmod.Enabled || c.Kmod.AgentMaxAge.Hours() != 24 {
		t.Errorf("set: %+v %v", c, err)
	}
	for _, v := range []string{"1h", "800h"} {
		if _, err := loadCryptoCfg(t, "[kmod]\nagent_max_age = \""+v+"\"\n"); err == nil {
			t.Errorf("agent_max_age %s accepted", v)
		}
	}
}
