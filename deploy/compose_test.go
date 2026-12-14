// Package deploy holds tests for the shipped deployment recipes.
package deploy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// authenticatedPorts lists the only services that may publish a port. The upstream behind each one has
// authentication in front of it: oauth2-proxy does the OIDC login, and Traefik sends the UI to oauth2-proxy and
// the status path through a basicAuth middleware (checked in TestTraefikStatusRouterHasBasicAuth).
// A new published port needs a new entry here and a reason.
var authenticatedPorts = map[string]string{
	"oauth2-proxy": "OIDC login in front of the UI",
	"traefik":      "TLS edge; UI goes to oauth2-proxy, status goes through basicAuth",
}

type composeFile struct {
	Services map[string]struct {
		Ports []any `yaml:"ports"`
	} `yaml:"services"`
}

func TestNoUnauthenticatedPublishedPort(t *testing.T) {
	files, err := filepath.Glob("compose*.yaml")
	if err != nil || len(files) == 0 {
		t.Fatalf("no compose files found: %v", err)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var c composeFile
		if err := yaml.Unmarshal(raw, &c); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for name, svc := range c.Services {
			if len(svc.Ports) == 0 {
				continue
			}
			if strings.Contains(name, "status") {
				t.Errorf("%s: service %q publishes a port; the status API has no login and must use a unix socket", f, name)
			}
			if _, ok := authenticatedPorts[name]; !ok {
				t.Errorf("%s: service %q publishes a port but no authentication is known in front of it", f, name)
			}
		}
	}
}

// The status bridge must not join any network of a proxy: no network_mode "service:..." and no "networks" in the
// override for own-proxy mode.
func TestByoStatusBridgeHasNoNetwork(t *testing.T) {
	raw, err := os.ReadFile("compose.byo-proxy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Services map[string]struct {
			NetworkMode string `yaml:"network_mode"`
			Networks    any    `yaml:"networks"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	b, ok := c.Services["status-bridge"]
	if !ok {
		t.Fatal("status-bridge missing in compose.byo-proxy.yaml")
	}
	if b.NetworkMode != "none" || b.Networks != nil {
		t.Errorf("status-bridge must have network_mode none and no networks, got %q / %v", b.NetworkMode, b.Networks)
	}
	if strings.Contains(string(raw), "TCP-LISTEN") {
		t.Error("compose.byo-proxy.yaml must not make a TCP listener for the status API")
	}
}

func TestTraefikStatusRouterHasBasicAuth(t *testing.T) {
	raw, err := os.ReadFile("traefik-dynamic.yaml")
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	if !strings.Contains(s, "basicAuth:") || !strings.Contains(s, "pw-status-auth") {
		t.Error("traefik-dynamic.yaml: the status router needs the pw-status-auth basicAuth middleware")
	}
}

// The proxy examples must reach the status API over the unix socket with Basic Auth in front, never over TCP.
func TestByoExamplesUseSocketWithAuth(t *testing.T) {
	for f, want := range map[string][]string{
		"byo-proxy/nginx.conf": {"proxy_pass http://unix:", "auth_basic_user_file"},
		"byo-proxy/Caddyfile":  {"reverse_proxy unix/", "basic_auth"},
	} {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		s := string(raw)
		for _, w := range want {
			if !strings.Contains(s, w) {
				t.Errorf("%s: missing %q", f, w)
			}
		}
		for _, line := range strings.Split(s, "\n") {
			l := strings.TrimSpace(line)
			if !strings.HasPrefix(l, "#") && strings.Contains(l, "8081") {
				t.Errorf("%s: TCP 8081 upstream: %q", f, l)
			}
		}
	}
}

// A service with a memory limit must not use swap on top: the cgroup then kills the process instead of
// the VM thrashing. The app services must also set GOMEMLIMIT below their limit.
func TestMemswapEqualsMemLimit(t *testing.T) {
	files, _ := filepath.Glob("compose*.yaml")
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var c struct {
			Services map[string]struct {
				MemLimit     string            `yaml:"mem_limit"`
				MemswapLimit string            `yaml:"memswap_limit"`
				Environment  map[string]string `yaml:"environment"`
			} `yaml:"services"`
		}
		if err := yaml.Unmarshal(raw, &c); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for name, svc := range c.Services {
			if svc.MemLimit == "" {
				continue
			}
			if svc.MemswapLimit != svc.MemLimit {
				t.Errorf("%s: service %q has mem_limit %q but memswap_limit %q; they must be equal (no swap)", f, name, svc.MemLimit, svc.MemswapLimit)
			}
			if (name == "patchsight" || name == "chatbot") && svc.Environment["GOMEMLIMIT"] == "" {
				t.Errorf("%s: service %q has no GOMEMLIMIT", f, name)
			}
		}
	}
}
