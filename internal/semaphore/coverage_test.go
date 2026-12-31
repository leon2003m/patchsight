package semaphore

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"patchsight/internal/secret"
)

// jsonServer answers every request with the given status and body and records the path and token.
func jsonServer(t *testing.T, status int, body string, path, auth *string) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if path != nil {
			*path = r.URL.Path
		}
		if auth != nil {
			*auth = r.Header.Get("Authorization")
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(s.Close)
	return s
}

func covClient(t *testing.T, url string, token secret.Secret) *Client {
	t.Helper()
	c, err := New(Config{BaseURL: url, ProjectID: 7, StatusToken: token,
		HostExists: func(context.Context, string) (bool, error) { return true, nil }})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestGetTemplateArguments(t *testing.T) {
	for _, c := range []struct {
		name, body string
		wantArgs   []string
		wantInv    int
		wantErr    string
	}{
		{"json string array", `{"inventory_id":3,"arguments":"[\"--limit\",\"x\"]"}`, []string{"--limit", "x"}, 3, ""},
		{"plain array", `{"inventory_id":4,"arguments":["-v"]}`, []string{"-v"}, 4, ""},
		{"null", `{"inventory_id":5,"arguments":null}`, nil, 5, ""},
		{"absent", `{"inventory_id":6}`, nil, 6, ""},
		{"empty string", `{"inventory_id":8,"arguments":""}`, nil, 8, ""},
		{"not an array", `{"inventory_id":1,"arguments":"{\"a\":1}"}`, nil, 0, "arguments are not a JSON string array"},
		{"array of numbers", `{"inventory_id":1,"arguments":[1,2]}`, nil, 0, "arguments are not a JSON string array"},
		{"not json", `<html>`, nil, 0, "unexpected response"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var path, auth string
			s := jsonServer(t, 200, c.body, &path, &auth)
			def, err := covClient(t, s.URL, secret.New("tok")).GetTemplate(context.Background(), 12)
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("err = %v, want %q", err, c.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if def.InventoryID != c.wantInv || strings.Join(def.Arguments, "|") != strings.Join(c.wantArgs, "|") {
				t.Errorf("%+v", def)
			}
			if path != "/api/project/7/templates/12" || auth != "Bearer tok" {
				t.Errorf("path %q auth %q", path, auth)
			}
		})
	}
}

func TestGetInventory(t *testing.T) {
	var path string
	s := jsonServer(t, 200, `{"type":"file","inventory":"inv/hosts.ini","repository_id":9}`, &path, nil)
	def, err := covClient(t, s.URL, secret.New("tok")).GetInventory(context.Background(), 5)
	if err != nil {
		t.Fatal(err)
	}
	if def != (InventoryDef{Type: "file", Inventory: "inv/hosts.ini", RepositoryID: 9}) || path != "/api/project/7/inventory/5" {
		t.Errorf("%+v %q", def, path)
	}
	if _, err := covClient(t, jsonServer(t, 200, `[]`, nil, nil).URL, secret.New("tok")).GetInventory(context.Background(), 5); err == nil {
		t.Error("a JSON array instead of an object must be an error")
	}
}

func TestGetJSONErrors(t *testing.T) {
	ctx := context.Background()
	big := `{"inventory_id":1,"pad":"` + strings.Repeat("x", maxResponseBytes) + `"}`
	for _, c := range []struct {
		name   string
		status int
		body   string
		forbid bool
		want   string
	}{
		{"401", 401, "", true, "access denied"},
		{"403", 403, "", true, "access denied"},
		{"404", 404, "secret-body", false, "HTTP status 404"},
		{"500", 500, "", false, "HTTP status 500"},
		{"redirect not followed", 302, "", false, "HTTP status 302"},
		{"too large", 200, big, false, "response too large"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := jsonServer(t, c.status, c.body, nil, nil)
			_, err := covClient(t, s.URL, secret.New("tok")).GetTemplate(ctx, 1)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
			if errors.Is(err, ErrForbidden) != c.forbid {
				t.Errorf("ErrForbidden = %v", errors.Is(err, ErrForbidden))
			}
			// neither the response body nor the token may leak into the error
			if strings.Contains(err.Error(), "secret-body") || strings.Contains(err.Error(), "Bearer") {
				t.Errorf("leak: %v", err)
			}
		})
	}
}

func TestGetJSONConfigErrors(t *testing.T) {
	ctx := context.Background()
	if _, err := covClient(t, "http://x.invalid", secret.Secret{}).GetTemplate(ctx, 1); err == nil || !strings.Contains(err.Error(), "no status token") {
		t.Errorf("no token: %v", err)
	}
	c := covClient(t, "http://x.invalid", secret.New("tok"))
	c.cfg.ProjectID = 0
	if _, err := c.GetInventory(ctx, 1); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Errorf("no project: %v", err)
	}
	c.cfg.ProjectID, c.cfg.BaseURL = 7, ""
	if _, err := c.GetInventory(ctx, 1); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Errorf("no url: %v", err)
	}
}

// A transport error must not carry the request URL (it would show the project and the host).
func TestGetJSONTransportErrorWithoutURL(t *testing.T) {
	s := httptest.NewServer(http.NotFoundHandler())
	url := s.URL
	s.Close() // connection refused
	_, err := covClient(t, url, secret.New("tok")).GetTemplate(context.Background(), 1)
	if err == nil {
		t.Fatal("want error")
	}
	if strings.Contains(err.Error(), url) || strings.Contains(err.Error(), "/api/project") {
		t.Errorf("URL in error: %v", err)
	}
}

func TestIsFinal(t *testing.T) {
	for st, want := range map[string]bool{"success": true, "error": true, "stopped": true, "running": false, "waiting": false, "": false, "Success": false} {
		if IsFinal(st) != want {
			t.Errorf("IsFinal(%q) = %v", st, !want)
		}
	}
}

func TestTruncate(t *testing.T) {
	if got := truncate(strings.Repeat("a", 32)); got != strings.Repeat("a", 32) {
		t.Errorf("32 bytes must stay whole: %q", got)
	}
	if got := truncate(strings.Repeat("a", 33)); got != strings.Repeat("a", 32)+"..." {
		t.Errorf("33 bytes: %q", got)
	}
}

func TestTemplatesAndStacksSorted(t *testing.T) {
	c, err := New(Config{BaseURL: "http://x.invalid", ProjectID: 1,
		Templates: map[string]Template{
			"zeta":  {Alias: "alias-zeta-0001", AllowedVars: []string{VarHost, VarTag}},
			"alpha": {Alias: "alias-alpha-001"},
		},
		Stacks:     []string{"paperless", "grafana", "grafana"},
		HostExists: func(context.Context, string) (bool, error) { return true, nil }})
	if err != nil {
		t.Fatal(err)
	}
	ts := c.Templates()
	if len(ts) != 2 || ts[0].Name != "alpha" || ts[1].Name != "zeta" || len(ts[0].Vars) != 0 || strings.Join(ts[1].Vars, ",") != "target_host,image_tag" {
		t.Errorf("%+v", ts)
	}
	// the returned vars are a copy: changing them must not change the allowlist
	ts[1].Vars[0] = "changed"
	if c.cfg.Templates["zeta"].AllowedVars[0] != VarHost {
		t.Error("Templates leaks the internal slice")
	}
	if got := strings.Join(c.Stacks(), ","); got != "grafana,paperless" {
		t.Errorf("stacks %q", got)
	}
}

func TestNewRequiresHostExists(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Error("HostExists is required")
	}
}
