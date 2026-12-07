package config

import (
	"strings"
	"testing"
)

const slaBase = "kill_switch_path = \"/k\"\npublic_url = \"https://pw.example\"\n"

func TestSLAConfig(t *testing.T) {
	c, err := Load(write(t, slaBase))
	if err != nil {
		t.Fatal(err)
	}
	if c.SLA.Enabled || c.SLA.Days() != [3]int{7, 30, 90} {
		t.Errorf("defaults: %+v %v", c.SLA, c.SLA.Days())
	}
	c, err = Load(write(t, slaBase+"[history]\nenabled = true\n[sla]\nenabled = true\nact_now_days = 3\nrest_days = 120\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !c.SLA.Enabled || c.SLA.Days() != [3]int{3, 30, 120} {
		t.Errorf("values: %+v %v", c.SLA, c.SLA.Days())
	}
	for name, tc := range map[string]struct{ in, want string }{
		"no history": {"[sla]\nenabled = true\n", "needs history.enabled"},
		"negative":   {"[sla]\nhigh_days = -1\n", "sla.high_days"},
		"too large":  {"[sla]\nact_now_days = 4000\n", "sla.act_now_days"},
	} {
		if _, err := Load(write(t, slaBase+tc.in)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
}
