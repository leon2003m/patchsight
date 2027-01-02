package semaphore

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestListTemplates(t *testing.T) {
	f := newFake(t)
	f.status = http.StatusOK
	f.respBody = `[{"id":12,"name":"System update","playbook":"system-update.yml","extra":{"x":1}},
		{"id":0,"name":"zero id","playbook":"a.yml"},
		{"id":-3,"name":"neg id","playbook":"a.yml"},
		{"id":13,"name":"Bad\nname","playbook":"a.yml"},
		{"id":14,"name":"fine","playbook":"../etc/passwd"},
		{"id":15,"name":"fine","playbook":"<script>.yml"}]`
	c := newClient(t, f)
	got, err := c.ListTemplates(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if f.last.method != "GET" || f.last.path != "/api/project/7/templates" || f.last.auth != "Bearer statustok" {
		t.Errorf("request: %+v", f.last)
	}
	if len(got) != 4 { // ids 0 and -3 dropped
		t.Fatalf("got %+v", got)
	}
	if got[0] != (RemoteTemplate{ID: 12, Name: "System update", Playbook: "system-update.yml"}) {
		t.Errorf("good one: %+v", got[0])
	}
	for _, r := range got[1:] {
		if !r.Bad || r.Name != "" || r.Playbook != "" {
			t.Errorf("bad values must be cleared and flagged: %+v", r)
		}
	}
}

func TestListTemplatesFailures(t *testing.T) {
	f := newFake(t)
	f.status = http.StatusOK
	c := newClient(t, f)
	for name, body := range map[string]string{
		"huge":     `[{"id":1,"name":"a","playbook":"` + strings.Repeat("a", 2<<20) + `"}]`,
		"bad json": `nope`,
		"object":   `{"id":1}`,
		"id text":  `[{"id":"x"}]`,
	} {
		f.respBody = body
		if _, err := c.ListTemplates(context.Background()); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	for _, code := range []int{http.StatusForbidden, http.StatusNotFound, http.StatusFound, http.StatusInternalServerError} {
		f.status, f.respBody = code, `[]`
		if _, err := c.ListTemplates(context.Background()); err == nil || strings.Contains(err.Error(), f.URL) {
			t.Errorf("status %d: err=%v", code, err)
		}
	}
}

func TestListTemplatesNeedsToken(t *testing.T) {
	c, err := New(Config{BaseURL: "https://s", ProjectID: 1, HostExists: func(context.Context, string) (bool, error) { return false, nil }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ListTemplates(context.Background()); err == nil {
		t.Error("no token: expected error")
	}
}

func TestValidPlaybook(t *testing.T) {
	for s, want := range map[string]bool{
		"system-update.yml": true, "roles/a/site.yml": true, "a": true,
		"": false, "../x.yml": false, "a//b": false, "/abs.yml": false, " a.yml": false, "a b.yml": false,
		"a\n.yml": false, strings.Repeat("a", 201): false,
	} {
		if ValidPlaybook(s) != want {
			t.Errorf("ValidPlaybook(%q) != %v", s, want)
		}
	}
}
