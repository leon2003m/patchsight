package config

import "testing"

func TestAuditKeyFileIsOptional(t *testing.T) {
	c, err := Load(write(t, "kill_switch_path = \"/k\"\n"))
	if err != nil || c.AuditKeyFile != "" {
		t.Fatalf("default: %q %v", c.AuditKeyFile, err)
	}
	c, err = Load(write(t, "kill_switch_path = \"/k\"\naudit_key_file = \"/run/secrets/audit_key\"\n"))
	if err != nil || c.AuditKeyFile != "/run/secrets/audit_key" {
		t.Fatalf("set: %q %v", c.AuditKeyFile, err)
	}
}
