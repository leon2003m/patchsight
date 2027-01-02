package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// A host that is down keeps its old Zabbix values; a fresh sync must not make the
// host look as if it reported just now: ReportedAt is the newest Zabbix clock, never
// the sync time, and "" (unknown) without any clock.
func TestReportedAtIsZabbixClockNotSyncTime(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	sync := time.Date(2026, 12, 6, 18, 48, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return sync })
	down := sync.Add(-30 * time.Hour)
	itemNewer := down.Add(10 * time.Minute)
	snaps := []HostSnapshot{
		{Name: "down", ZabbixID: "1", PackagesAt: down, ItemClocks: map[string]time.Time{"patchsight.reboot": itemNewer}},
		{Name: "live", ZabbixID: "2", PackagesAt: sync.Add(-time.Minute)},
		{Name: "noclock", ZabbixID: "3"},
	}
	read := func() map[string]HostSummary {
		hs, err := s.ListHosts(ctx)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]HostSummary{}
		for _, h := range hs {
			m[h.Name] = h
		}
		return m
	}
	if err := s.ReplaceSnapshot(ctx, snaps); err != nil {
		t.Fatal(err)
	}
	got := read()
	if g := got["down"].ReportedAt; g != itemNewer.Format(time.RFC3339Nano) {
		t.Fatalf("down host: ReportedAt %q, want newest item clock %s", g, itemNewer)
	}
	if got["down"].UpdatedAt == "" || got["down"].ReportedAt == got["down"].UpdatedAt {
		t.Fatalf("sync time must stay separate: %+v", got["down"])
	}
	if g := got["live"].ReportedAt; g != sync.Add(-time.Minute).Format(time.RFC3339Nano) {
		t.Fatalf("live host: %q", g)
	}
	if g := got["noclock"].ReportedAt; g != "" {
		t.Fatalf("no clock must be unknown, got %q", g)
	}
	sync = sync.Add(time.Hour) // another sync with the same old clocks
	if err := s.ReplaceSnapshot(ctx, snaps); err != nil {
		t.Fatal(err)
	}
	if g := read()["down"].ReportedAt; g != itemNewer.Format(time.RFC3339Nano) {
		t.Fatalf("after resync: %q", g)
	}
}
