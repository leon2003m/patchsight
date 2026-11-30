package statusapi

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"patchsight/internal/playbook"
)

func TestHealthPlaybookCheck(t *testing.T) {
	ts := time.Date(2026, 11, 8, 9, 30, 0, 0, time.UTC)
	for name, tc := range map[string]struct {
		h    Health
		want string
	}{
		"no check wired":  {Health{}, `"playbook_check":{"checked_at":null,"ok":true,"problems":0}`},
		"all ok":          {Health{Playbook: func() playbook.Health { return playbook.Health{CheckedAt: ts, OK: true} }}, `"playbook_check":{"checked_at":"2026-11-08T09:30:00Z","ok":true,"problems":0}`},
		"problems":        {Health{Playbook: func() playbook.Health { return playbook.Health{CheckedAt: ts, Problems: 2} }}, `"playbook_check":{"checked_at":"2026-11-08T09:30:00Z","ok":false,"problems":2}`},
		"never succeeded": {Health{Playbook: func() playbook.Health { return playbook.Health{Problems: 3} }}, `"playbook_check":{"checked_at":null,"ok":false,"problems":3}`},
	} {
		_, body := getHealth(t, fakeSrc{}, tc.h)
		if !strings.Contains(body, tc.want) {
			t.Errorf("%s: %s", name, body)
		}
	}
}

func TestTenantEndpointHasNoPlaybookCheck(t *testing.T) {
	s, _ := tenantFixture(t, "a")
	h := HandlerTenants(s, Health{Refresh: s.RefreshState, Playbook: func() playbook.Health { return playbook.Health{Problems: 1} }}, fixed, []string{"a"})
	body := do(h, "GET", "/api/v1/status/tenant/a").Body.String()
	if strings.Contains(body, "playbook") {
		t.Errorf("tenant endpoint carries the playbook check: %s", body)
	}
	var got struct {
		Health map[string]json.RawMessage `json:"health"`
	}
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	if _, ok := got.Health["playbook_check"]; ok {
		t.Error("playbook_check present")
	}
	if g := do(h, "GET", "/api/v1/status").Body.String(); !strings.Contains(g, `"playbook_check":{"checked_at":null,"ok":false,"problems":1}`) {
		t.Errorf("global: %s", g)
	}
}
