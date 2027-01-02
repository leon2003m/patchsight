package config

import "testing"

func TestLoadAssessment(t *testing.T) {
	const base = "kill_switch_path = \"/k\"\n"
	c, err := Load(write(t, base))
	if err != nil || c.Assessment.DefaultExpiry.Hours() != 90*24 {
		t.Fatalf("defaults: %+v %v", c.Assessment, err)
	}
	c, err = Load(write(t, base+"[assessment]\ndefault_expiry = \"8760h\""))
	if err != nil || c.Assessment.DefaultExpiry.Hours() != 365*24 {
		t.Fatalf("max: %+v %v", c.Assessment, err)
	}
	if _, err = Load(write(t, base+"[assessment]\ndefault_expiry = \"24h\"")); err != nil {
		t.Errorf("min: %v", err)
	}
	for name, in := range map[string]string{
		"too long":     "default_expiry = \"8761h\"",
		"too short":    "default_expiry = \"23h\"",
		"negative":     "default_expiry = \"-24h\"",
		"not duration": "default_expiry = \"90d\"",
		"unknown key":  "expiry = \"24h\"",
	} {
		if _, err := Load(write(t, base+"[assessment]\n"+in)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}
