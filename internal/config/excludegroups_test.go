package config

import "testing"

func TestZabbixHostGroupLists(t *testing.T) {
	c, err := Load(write(t, "kill_switch_path = \"/k\"\n[zabbix]\nhost_groups = [\"A\"]\nexclude_host_groups = [\"Web checks\", \"SNMP\"]"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Zabbix.ExcludeHostGroups) != 2 || c.Zabbix.ExcludeHostGroups[0] != "Web checks" {
		t.Errorf("exclude_host_groups = %v", c.Zabbix.ExcludeHostGroups)
	}
	c, err = Load(write(t, `kill_switch_path = "/k"`))
	if err != nil || len(c.Zabbix.ExcludeHostGroups) != 0 {
		t.Errorf("default: %v %v", c.Zabbix.ExcludeHostGroups, err)
	}
	for name, in := range map[string]string{
		"empty name":      "[zabbix]\nexclude_host_groups = [\"\"]",
		"blank name":      "[zabbix]\nexclude_host_groups = [\"  \"]",
		"newline in name": "[zabbix]\nexclude_host_groups = [\"a\\nb\"]",
		"bad host_groups": "[zabbix]\nhost_groups = [\"\"]",
		"not a list":      "[zabbix]\nexclude_host_groups = \"x\"",
	} {
		if _, err := Load(write(t, "kill_switch_path = \"/k\"\n"+in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
