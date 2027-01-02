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

func TestMCPResourceMetadataConfig(t *testing.T) {
	base := "kill_switch_path = \"/k\"\n[mcp]\nenabled = true\nlisten = \"unix:/m\"\n[mcp.resource_metadata]\n"
	c, err := Load(write(t, base+"resource = \"https://pw.example/mcp\"\nauthorization_servers = [\"https://id.example/realms/pw\"]\nscopes_supported = [\"openid\", \"patchsight-mcp\"]"))
	if err != nil {
		t.Fatal(err)
	}
	rm := c.MCP.ResourceMetadata
	if !rm.Enabled() || rm.Resource != "https://pw.example/mcp" || len(rm.AuthorizationServers) != 1 || len(rm.ScopesSupported) != 2 {
		t.Fatalf("loaded %+v", rm)
	}
	c, err = Load(write(t, "kill_switch_path = \"/k\"\n[mcp]\nenabled = true\nlisten = \"unix:/m\""))
	if err != nil || c.MCP.ResourceMetadata.Enabled() {
		t.Fatalf("default must be off: %+v %v", c.MCP.ResourceMetadata, err)
	}
	for name, in := range map[string]string{
		"port and no scopes": "resource = \"https://pw.example:8443/mcp\"\nauthorization_servers = [\"https://id.example\"]",
		"root resource":      "resource = \"https://pw.example\"\nauthorization_servers = [\"https://id.example\"]",
		"nested path":        "resource = \"https://pw.example/api/mcp\"\nauthorization_servers = [\"https://a.example\", \"https://b.example/x\"]",
	} {
		if _, err := Load(write(t, base+in)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	as := "\nauthorization_servers = [\"https://id.example\"]"
	for name, in := range map[string]string{
		"no resource":          "authorization_servers = [\"https://id.example\"]",
		"only scopes":          "scopes_supported = [\"a\"]",
		"no auth server":       "resource = \"https://pw.example/mcp\"",
		"empty auth servers":   "resource = \"https://pw.example/mcp\"\nauthorization_servers = []",
		"http resource":        "resource = \"http://pw.example/mcp\"" + as,
		"relative resource":    "resource = \"/mcp\"" + as,
		"resource query":       "resource = \"https://pw.example/mcp?x=1\"" + as,
		"resource empty query": "resource = \"https://pw.example/mcp?\"" + as,
		"resource fragment":    "resource = \"https://pw.example/mcp#f\"" + as,
		"resource userinfo":    "resource = \"https://u:p@pw.example/mcp\"" + as,
		"resource escaped":     "resource = \"https://pw.example/a%2Fb\"" + as,
		"resource dotdot":      "resource = \"https://pw.example/a/../mcp\"" + as,
		"resource quote":       "resource = \"https://pw.example/m\\\"cp\"" + as,
		"resource brace":       "resource = \"https://pw.example/{x}\"" + as,
		"http auth server":     "resource = \"https://pw.example/mcp\"\nauthorization_servers = [\"http://id.example\"]",
		"auth server query":    "resource = \"https://pw.example/mcp\"\nauthorization_servers = [\"https://id.example/?a=b\"]",
		"auth server fragment": "resource = \"https://pw.example/mcp\"\nauthorization_servers = [\"https://id.example/#a\"]",
		"auth server twice":    "resource = \"https://pw.example/mcp\"\nauthorization_servers = [\"https://id.example\", \"https://id.example\"]",
		"scope with space":     "resource = \"https://pw.example/mcp\"" + as + "\nscopes_supported = [\"a b\"]",
		"empty scope":          "resource = \"https://pw.example/mcp\"" + as + "\nscopes_supported = [\"\"]",
		"unknown key":          "resource = \"https://pw.example/mcp\"" + as + "\ntoken_endpoint = \"https://x\"",
	} {
		if _, err := Load(write(t, base+in)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}
