package config

import "testing"

func TestMCPConfig(t *testing.T) {
	c, err := Load(write(t, `kill_switch_path = "/k"`))
	if err != nil || c.MCP.Enabled || c.MCP.Listen != "" {
		t.Fatalf("default: %+v %v", c.MCP, err)
	}
	c, err = Load(write(t, "kill_switch_path = \"/k\"\n[mcp]\nenabled = true\nlisten = \"unix:/run/pw/mcp.sock\"\nallowed_origins = [\"https://app.example\"]"))
	if err != nil || !c.MCP.Enabled || c.MCP.Listen != "unix:/run/pw/mcp.sock" || len(c.MCP.AllowedOrigins) != 1 {
		t.Fatalf("enabled: %+v %v", c.MCP, err)
	}
	// a disabled section is not validated further
	if _, err := Load(write(t, "kill_switch_path = \"/k\"\n[mcp]\nlisten = \"127.0.0.1:8080\"")); err != nil {
		t.Errorf("disabled with listen: %v", err)
	}
	for name, in := range map[string]string{
		"no listen":        "kill_switch_path = \"/k\"\n[mcp]\nenabled = true",
		"shares web":       "kill_switch_path = \"/k\"\nallow_tcp_listen = true\nlisten = \"127.0.0.1:8080\"\n[mcp]\nenabled = true\nallow_tcp_listen = true\nlisten = \"127.0.0.1:8080\"",
		"shares default":   "kill_switch_path = \"/k\"\nlisten = \"unix:/run/patchsight/web.sock\"\n[mcp]\nenabled = true\nlisten = \"unix:/run/patchsight/web.sock\"",
		"shares status":    "kill_switch_path = \"/k\"\nstatus_listen = \"unix:/s\"\n[mcp]\nenabled = true\nlisten = \"unix:/s\"",
		"origin with path": "kill_switch_path = \"/k\"\n[mcp]\nenabled = true\nlisten = \"unix:/m\"\nallowed_origins = [\"https://a/b\"]",
		"origin no scheme": "kill_switch_path = \"/k\"\n[mcp]\nenabled = true\nlisten = \"unix:/m\"\nallowed_origins = [\"a.example\"]",
		"unknown key":      "kill_switch_path = \"/k\"\n[mcp]\nenabled = true\nlisten = \"unix:/m\"\ntoken = \"x\"",
	} {
		if _, err := Load(write(t, in)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}
