package statusapi

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
	"patchsight/internal/vuln"
)

type healthDoc struct {
	Version int `json:"version"`
	Health  struct {
		TrivyDB struct {
			Enabled   bool    `json:"enabled"`
			Present   bool    `json:"present"`
			UpdatedAt *string `json:"updated_at"`
			Stale     bool    `json:"stale"`
		} `json:"trivy_db"`
		Inventory struct {
			LastOKAt        *string  `json:"last_ok_at"`
			AgeSeconds      *int64   `json:"age_seconds"`
			LastAttemptAt   *string  `json:"last_attempt_at"`
			Failed          bool     `json:"failed"`
			Reason          string   `json:"reason"`
			Stale           bool     `json:"stale"`
			SkippedHosts    int      `json:"skipped_hosts"`
			SkippedIDs      []string `json:"skipped_host_ids"`
			UnassignedHosts int      `json:"unassigned_hosts"`
			AmbiguousHosts  int      `json:"ambiguous_hosts"`
		} `json:"inventory"`
		HostCount int `json:"host_count"`
	} `json:"health"`
}

func getHealth(t *testing.T, src fakeSrc, h Health) (healthDoc, string) {
	t.Helper()
	body := do(Handler(src, h, fixed), "GET", "/api/v1/status").Body.String()
	var d healthDoc
	if err := json.Unmarshal([]byte(body), &d); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
	return d, body
}

func refreshOf(rs store.RefreshState) func(context.Context) (store.RefreshState, error) {
	return func(context.Context) (store.RefreshState, error) { return rs, nil }
}

func TestHealthTrivyDB(t *testing.T) {
	now := fixed()
	hosts := fakeSrc{hs: []store.HostStatus{{Name: "a"}, {Name: "b"}}}

	d, _ := getHealth(t, hosts, Health{DB: func() vuln.DBStatus { return vuln.DBStatus{Present: true, UpdatedAt: now.Add(-time.Hour)} }})
	db := d.Health.TrivyDB
	if !db.Enabled || !db.Present || db.Stale || db.UpdatedAt == nil || *db.UpdatedAt != "2026-11-08T09:00:00Z" || d.Health.HostCount != 2 {
		t.Errorf("fresh: %+v", d.Health)
	}
	d, _ = getHealth(t, hosts, Health{DB: func() vuln.DBStatus {
		return vuln.DBStatus{Present: true, UpdatedAt: now.Add(-72 * time.Hour), Stale: true}
	}})
	if db = d.Health.TrivyDB; !db.Present || !db.Stale || db.UpdatedAt == nil {
		t.Errorf("stale: %+v", db)
	}
	d, _ = getHealth(t, hosts, Health{DB: func() vuln.DBStatus { return vuln.DBStatus{Stale: true} }})
	if db = d.Health.TrivyDB; db.Present || !db.Stale || db.UpdatedAt != nil {
		t.Errorf("missing: %+v", db)
	}
	// CVE matching switched off: nothing is scanned, which is not healthy.
	d, _ = getHealth(t, hosts, Health{})
	if db = d.Health.TrivyDB; db.Enabled || db.Present || !db.Stale {
		t.Errorf("disabled: %+v", db)
	}
}

func TestHealthInventory(t *testing.T) {
	now := fixed()
	max := 30 * time.Minute
	src := fakeSrc{}

	d, _ := getHealth(t, src, Health{Refresh: refreshOf(store.RefreshState{LastOK: now.Add(-5 * time.Minute), LastAttempt: now.Add(-time.Minute)}), MaxAge: max})
	inv := d.Health.Inventory
	if inv.Failed || inv.Stale || inv.AgeSeconds == nil || *inv.AgeSeconds != 300 || inv.LastOKAt == nil || inv.Reason != "" {
		t.Errorf("ok: %+v", inv)
	}
	d, body := getHealth(t, src, Health{Refresh: refreshOf(store.RefreshState{LastOK: now.Add(-5 * time.Minute), LastAttempt: now, Failed: true, Reason: store.ReasonZeroHosts}), MaxAge: max})
	if inv = d.Health.Inventory; !inv.Failed || !inv.Stale || inv.Reason != "zero_hosts" {
		t.Errorf("zero hosts: %+v", inv)
	}
	if d.Health.Inventory.LastOKAt == nil {
		t.Error("last_ok_at must survive a failure")
	}
	_ = body
	// One failed refresh is not stale; two in a row are.
	d, _ = getHealth(t, src, Health{Refresh: refreshOf(store.RefreshState{LastOK: now.Add(-5 * time.Minute), LastAttempt: now, Failed: true, Reason: store.ReasonZabbix, ConsecutiveFailures: 1}), MaxAge: max})
	if inv = d.Health.Inventory; !inv.Failed || inv.Stale {
		t.Errorf("one failure: %+v", inv)
	}
	d, _ = getHealth(t, src, Health{Refresh: refreshOf(store.RefreshState{LastOK: now.Add(-5 * time.Minute), LastAttempt: now, Failed: true, Reason: store.ReasonZabbix, ConsecutiveFailures: 2}), MaxAge: max})
	if inv = d.Health.Inventory; !inv.Failed || !inv.Stale {
		t.Errorf("two failures: %+v", inv)
	}
	d, _ = getHealth(t, src, Health{Refresh: refreshOf(store.RefreshState{LastOK: now.Add(-2 * time.Hour)}), MaxAge: max})
	if inv = d.Health.Inventory; inv.Failed || !inv.Stale {
		t.Errorf("old: %+v", inv)
	}
	d, _ = getHealth(t, src, Health{Refresh: refreshOf(store.RefreshState{Failed: true, Reason: store.ReasonZabbix}), MaxAge: max})
	if inv = d.Health.Inventory; !inv.Failed || inv.LastOKAt != nil || inv.AgeSeconds != nil {
		t.Errorf("never ok: %+v", inv)
	}
	// Never succeeded and not even attempted: not stale right after the start, stale once the process has been up longer than the limit.
	d, _ = getHealth(t, src, Health{Refresh: refreshOf(store.RefreshState{}), MaxAge: max, Started: now.Add(-10 * time.Minute)})
	if inv = d.Health.Inventory; inv.Stale {
		t.Errorf("fresh start: %+v", inv)
	}
	d, _ = getHealth(t, src, Health{Refresh: refreshOf(store.RefreshState{}), MaxAge: max, Started: now.Add(-2 * time.Hour)})
	if inv = d.Health.Inventory; inv.Failed || !inv.Stale || inv.LastOKAt != nil {
		t.Errorf("never succeeded, up for 2h: %+v", inv)
	}
	d, _ = getHealth(t, src, Health{Refresh: refreshOf(store.RefreshState{LastAttempt: now.Add(-time.Minute)}), MaxAge: max, Started: now.Add(-2 * time.Hour)})
	if inv = d.Health.Inventory; !inv.Stale {
		t.Errorf("attempted but never succeeded, up for 2h: %+v", inv)
	}
}

func TestHealthShape(t *testing.T) {
	d, body := getHealth(t, fakeSrc{}, Health{})
	if d.Version != 1 {
		t.Error("version must stay 1")
	}
	// The raw item's preprocessing rejects "version": followed by anything but 1.
	if !regexp.MustCompile(`"version":\s*1`).MatchString(body) || regexp.MustCompile(`"version":\s*(?:[^1]|1[.0-9])`).MatchString(body) {
		t.Errorf("version regex of the template: %s", body)
	}
	if !strings.Contains(body, `"hosts":[]`) || !strings.Contains(body, `"host_count":0`) {
		t.Errorf("%s", body)
	}
}

func TestHealthRefreshErrorIsOpaque(t *testing.T) {
	h := Health{Refresh: func(context.Context) (store.RefreshState, error) {
		return store.RefreshState{}, errors.New("db path /secret")
	}}
	w := do(Handler(fakeSrc{}, h, fixed), "GET", "/api/v1/status")
	if w.Code != 500 || strings.Contains(w.Body.String(), "secret") {
		t.Errorf("%d %q", w.Code, w.Body.String())
	}
}

func TestHealthSkippedHosts(t *testing.T) {
	src := fakeSrc{}
	d, body := getHealth(t, src, Health{Refresh: refreshOf(store.RefreshState{})})
	if d.Health.Inventory.SkippedHosts != 0 || !strings.Contains(body, `"skipped_host_ids":[]`) {
		t.Errorf("none: %s", body)
	}
	d, _ = getHealth(t, src, Health{Refresh: refreshOf(store.RefreshState{SkippedCount: 3, SkippedIDs: []string{"10084", "10085"}})})
	if inv := d.Health.Inventory; inv.SkippedHosts != 3 || len(inv.SkippedIDs) != 2 || inv.SkippedIDs[0] != "10084" {
		t.Errorf("skipped: %+v", inv)
	}
}

func TestHealthTenantCounters(t *testing.T) {
	d, body := getHealth(t, fakeSrc{}, Health{Refresh: refreshOf(store.RefreshState{})})
	if !strings.Contains(body, `"unassigned_hosts":0`) || !strings.Contains(body, `"ambiguous_hosts":0`) {
		t.Errorf("zero counters must be present: %s", body)
	}
	d, _ = getHealth(t, fakeSrc{}, Health{Refresh: refreshOf(store.RefreshState{UnassignedCount: 2, AmbiguousCount: 1})})
	if inv := d.Health.Inventory; inv.UnassignedHosts != 2 || inv.AmbiguousHosts != 1 {
		t.Errorf("%+v", inv)
	}
}

// A failed scan stays visible in the status API: scan_state failed, no findings (unknown, not zero).
func TestFailedScanInStatusAPI(t *testing.T) {
	src := fakeSrc{hs: []store.HostStatus{{Name: "a", ScanState: store.ScanFailed, CoverageState: store.StateUnknown}}}
	body := do(Handler(src, Health{}, fixed), "GET", "/api/v1/status").Body.String()
	if !strings.Contains(body, `"scan_state":"failed"`) || !strings.Contains(body, `"findings":null`) || !strings.Contains(body, `"last_scan_ok":null`) {
		t.Errorf("%s", body)
	}
}

// zabbix_name is the Zabbix technical name for a derived host name, else null; JSON-escaped.
func TestZabbixNameInStatusAPI(t *testing.T) {
	src := fakeSrc{hs: []store.HostStatus{
		{Name: "Zabbix-server", ZabbixName: "Zabbix server <b>", CoverageState: store.StateUnknown},
		{Name: "web1", CoverageState: store.StateUnknown},
	}}
	body := do(Handler(src, Health{}, fixed), "GET", "/api/v1/status").Body.String()
	if !strings.Contains(body, "\"zabbix_name\":\"Zabbix server \\u003cb\\u003e\"") || !strings.Contains(body, `"zabbix_name":null`) {
		t.Errorf("%s", body)
	}
}
