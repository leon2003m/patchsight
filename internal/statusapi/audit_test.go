package statusapi

import (
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
)

func TestHealthAuditOK(t *testing.T) {
	src := fakeSrc{hs: []store.HostStatus{{Name: "a"}}}
	_, body := getHealth(t, src, Health{})
	if !strings.Contains(body, `"audit_ok":true`) {
		t.Errorf("audit_ok missing or false by default: %s", body)
	}
	_, body = getHealth(t, src, Health{AuditOK: func() bool { return false }})
	if !strings.Contains(body, `"audit_ok":false`) {
		t.Errorf("failed audit verification not reported: %s", body)
	}
}

func TestHealthHistoryOK(t *testing.T) {
	src := fakeSrc{hs: []store.HostStatus{{Name: "a"}}}
	_, body := getHealth(t, src, Health{})
	if !strings.Contains(body, `"history_ok":true`) || !strings.Contains(body, `"history_violations":0`) || !strings.Contains(body, `"history_failing_since":null`) {
		t.Errorf("history fields missing or failing by default: %s", body)
	}
	since := time.Date(2026, 3, 2, 10, 0, 0, 0, time.UTC)
	_, body = getHealth(t, src, Health{Check: func(f string) store.HistoryCheckResult {
		if f != store.CheckHistory {
			return store.HistoryCheckResult{LastRun: since}
		}
		return store.HistoryCheckResult{Violations: []string{"x: 1", "y: 2"}, FirstSeen: since}
	}})
	for _, want := range []string{`"history_ok":false`, `"history_violations":2`, `"history_failing_since":"2026-03-02T10:00:00Z"`} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s: %s", want, body)
		}
	}
	if strings.Contains(body, "x: 1") {
		t.Errorf("check names leaked: %s", body)
	}
}

func TestHealthAggregatesAndRollupsOK(t *testing.T) {
	src := fakeSrc{hs: []store.HostStatus{{Name: "a"}}}
	_, body := getHealth(t, src, Health{})
	for _, want := range []string{`"aggregates_ok":true`, `"rollups_ok":true`, `"aggregates_failing_since":null`, `"rollups_violations":0`} {
		if !strings.Contains(body, want) {
			t.Errorf("default lacks %s: %s", want, body)
		}
	}
	since := time.Date(2026, 3, 2, 10, 0, 0, 0, time.UTC)
	_, body = getHealth(t, src, Health{Check: func(f string) store.HistoryCheckResult {
		if f == store.CheckAggregates {
			return store.HistoryCheckResult{Violations: []string{"t: 1"}, FirstSeen: since}
		}
		if f == store.CheckRollups {
			return store.HistoryCheckResult{Violations: []string{"h1", "h2", "h3"}, FirstSeen: since}
		}
		return store.HistoryCheckResult{LastRun: since}
	}})
	for _, want := range []string{`"history_ok":true`, `"aggregates_ok":false`, `"aggregates_violations":1`, `"rollups_ok":false`, `"rollups_violations":3`, `"rollups_failing_since":"2026-03-02T10:00:00Z"`} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s: %s", want, body)
		}
	}
	if strings.Contains(body, "h1") {
		t.Errorf("host names leaked: %s", body)
	}
}

// A check without a finished run is not a passed check.
func TestHealthCheckNeverRanIsNotOK(t *testing.T) {
	src := fakeSrc{hs: []store.HostStatus{{Name: "a"}}}
	_, body := getHealth(t, src, Health{Check: func(string) store.HistoryCheckResult { return store.HistoryCheckResult{} }})
	for _, want := range []string{`"history_ok":false`, `"aggregates_ok":false`, `"rollups_ok":false`, `"aggregates_violations":0`, `"aggregates_failing_since":null`} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s: %s", want, body)
		}
	}
}
