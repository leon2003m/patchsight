package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadCryptoCfg(t *testing.T, body string) (*Config, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.toml")
	if err := os.WriteFile(p, []byte("kill_switch_path = \"/k\"\n"+body), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(p)
}

func TestCryptoDefaultsAndTargets(t *testing.T) {
	c, err := loadCryptoCfg(t, "[crypto]\nenabled = true\nnetwork_probe = true\ntargets = [\"pve1=192.0.2.10:8006\", \"mail=mail.example.test:25/smtp\", \"gw=[2001:db8::1]:443\", \"nas=nas.example.test\"]\n")
	if err != nil {
		t.Fatal(err)
	}
	cr := c.Crypto
	if !cr.DeepEnabled() || cr.Concurrency != 16 || cr.Timeout.Seconds() != 5 || cr.Interval.Hours() != 24 || cr.ProbePublic {
		t.Errorf("defaults: %+v", cr)
	}
	for _, p := range []int{8006, 8007, 3269, 443} {
		found := false
		for _, q := range cr.TLSPorts {
			found = found || p == q
		}
		if !found {
			t.Errorf("default port %d missing", p)
		}
	}
	ts := cr.ParsedTargets()
	if len(ts) != 4 || ts[0].Port != 8006 || ts[1].Proto != "smtp" || ts[2].Host != "2001:db8::1" || ts[3].Port != 0 {
		t.Errorf("targets: %+v", ts)
	}
	if cr.StartTLSMap()[25] != "smtp" {
		t.Error("starttls map")
	}
	if c2, _ := loadCryptoCfg(t, ""); c2.Crypto.Enabled {
		t.Error("crypto must be off by default")
	}
}

func TestCryptoValidation(t *testing.T) {
	bad := map[string]string{
		"target no name":   "targets = [\"host.example.test\"]",
		"target bad port":  "targets = [\"a=host.example.test:99999\"]",
		"target bad proto": "targets = [\"a=host.example.test:25/gopher\"]",
		"target twice":     "targets = [\"a=h1.example.test\", \"a=h2.example.test\"]",
		"bad starttls":     "starttls_ports = [\"25=gopher\"]",
		"bad port":         "tls_ports = [0]",
		"concurrency":      "concurrency = 1000",
		"timeout":          "timeout = \"1ms\"",
		"interval":         "interval = \"1m\"",
		"bad cidr":         "exclude = [\"10.0.0.0/99\"]",
		"rule category":    "[[crypto.rule]]\ncategory = \"nope\"\nseverity = \"HIGH\"",
		"rule severity":    "[[crypto.rule]]\ncategory = \"kex\"\nseverity = \"SEVERE\"",
		"rule unknown sev": "[[crypto.rule]]\ncategory = \"kex\"\nseverity = \"UNKNOWN\"",
	}
	for name, body := range bad {
		if _, err := loadCryptoCfg(t, "[crypto]\n"+body+"\n"); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	c, err := loadCryptoCfg(t, "[crypto]\nenabled = true\n[[crypto.rule]]\nid = \"p256\"\ncategory = \"pubkey\"\nalgorithm = \"ecdsa\"\nparam = \"P-256\"\nseverity = \"HIGH\"\nreason = \"owner\"\n")
	if err != nil {
		t.Fatal(err)
	}
	pol, err := c.Crypto.Policy()
	if err != nil || pol.Eval("pubkey", "ecdsa", "P-256", 256).Severity != "HIGH" {
		t.Errorf("policy %v", err)
	}
	if _, err := loadCryptoCfg(t, "[crypto]\nbogus = 1\n"); err == nil || !strings.Contains(err.Error(), "bogus") {
		t.Errorf("unknown key must stop the start: %v", err)
	}
}

func TestCryptoNetworkProbeAndAgentMaxAge(t *testing.T) {
	// Not set: off. PatchSight connects to no host unless the operator asks for it.
	c, err := loadCryptoCfg(t, "[crypto]\nenabled = true\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.Crypto.ProbeOn() || c.Crypto.ProbeWarn() {
		t.Error("network_probe not set: the probe must be off, without a warning")
	}
	if c.Crypto.AgentMaxAge.Hours() != 72 {
		t.Errorf("agent_max_age default: %v", c.Crypto.AgentMaxAge)
	}
	// Targets without network_probe = true would be silently ignored, so it is an error.
	const target = "targets = [\"pve1=192.0.2.10:8006\"]\n"
	if _, err := loadCryptoCfg(t, "[crypto]\nenabled = true\n"+target); err == nil || !strings.Contains(err.Error(), "network_probe = true") {
		t.Errorf("targets without network_probe must be an error: %v", err)
	}
	if _, err := loadCryptoCfg(t, "[crypto]\n"+target); err != nil {
		t.Errorf("a disabled section must not stop the start: %v", err)
	}
	c, err = loadCryptoCfg(t, "[crypto]\nenabled = true\nnetwork_probe = true\nagent_max_age = \"48h\"\ntargets = [\"pve1=192.0.2.10:8006\"]\n")
	if err != nil || !c.Crypto.ProbeOn() || !c.Crypto.ProbeWarn() || c.Crypto.AgentMaxAge.Hours() != 48 {
		t.Fatalf("explicit true: %+v %v", c.Crypto, err)
	}
	c, err = loadCryptoCfg(t, "[crypto]\nenabled = true\nnetwork_probe = false\n")
	if err != nil || c.Crypto.ProbeOn() || c.Crypto.ProbeWarn() {
		t.Fatalf("explicit false: %+v %v", c.Crypto, err)
	}
	// Explicit false and targets: targets would be silently ignored, so it is an error.
	if _, err := loadCryptoCfg(t, "[crypto]\nenabled = true\nnetwork_probe = false\ntargets = [\"pve1=192.0.2.10:8006\"]\n"); err == nil || !strings.Contains(err.Error(), "network_probe") {
		t.Errorf("targets with network_probe = false must be an error: %v", err)
	}
	for _, v := range []string{"1h", "23h", "721h", "-5h"} {
		if _, err := loadCryptoCfg(t, "[crypto]\nagent_max_age = \""+v+"\"\n"); err == nil {
			t.Errorf("agent_max_age %s must be rejected", v)
		}
	}
}
