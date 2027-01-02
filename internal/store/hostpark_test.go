package store

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestParkHost(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	s.SetHistory(HistoryOptions{Enabled: true})
	a := HostSnapshot{Name: "a", ZabbixID: "1", TenantID: "t1"}
	b := HostSnapshot{Name: "b", ZabbixID: "2", TenantID: "t2"}
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{a, b}); err != nil {
		t.Fatal(err)
	}
	for _, reason := range []string{"", "  ", "two\nlines", strings.Repeat("x", MaxParkReason+1)} {
		if err := s.ParkHost(ctx, AllScope, "admin", "a", reason); !errors.Is(err, ErrInvalid) {
			t.Errorf("reason %q: %v", reason, err)
		}
	}
	if err := s.ParkHost(ctx, TenantScope("t2"), "admin", "a", "off"); !errors.Is(err, ErrHostNotVisible) {
		t.Fatalf("other tenant: %v", err)
	}
	if err := s.ParkHost(ctx, TenantScope("t1"), "admin", "a", " off on purpose "); err != nil {
		t.Fatal(err)
	}
	// hidden at once, before the next inventory update
	hs, err := s.ListHostsScoped(ctx, AllScope)
	if err != nil || len(hs) != 1 || hs[0].Name != "b" {
		t.Fatalf("hosts = %+v, %v", hs, err)
	}
	if page, total, err := s.ListHostsPageScoped(ctx, AllScope, 0, 10); err != nil || total != 1 || len(page) != 1 {
		t.Fatalf("page = %+v %d %v", page, total, err)
	}
	p, ok, err := s.ParkedHostScoped(ctx, TenantScope("t1"), "a")
	if err != nil || !ok || p.Reason != "off on purpose" || p.ZabbixID != "1" || p.ParkedAt.IsZero() {
		t.Fatalf("parked = %+v %v %v", p, ok, err)
	}
	if _, ok, _ := s.ParkedHostScoped(ctx, TenantScope("t2"), "a"); ok {
		t.Fatal("parked row visible to another tenant")
	}
	// not purged while its rows are still in the inventory
	if _, err := purgeName(ctx, s, AllScope, "admin", "a"); !errors.Is(err, ErrHostPresent) {
		t.Fatalf("purge before the update: %v", err)
	}
	// the collector leaves it out; the purge works and the park stays
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{b}); err != nil {
		t.Fatal(err)
	}
	if _, err := purgeName(ctx, s, AllScope, "admin", "a"); err != nil {
		t.Fatal(err)
	}
	if ps, err := s.ParkedHostsScoped(ctx, AllScope); err != nil || len(ps) != 1 {
		t.Fatalf("after purge = %+v %v", ps, err)
	}
	if err := s.UnparkHost(ctx, TenantScope("t2"), "admin", "1"); !errors.Is(err, ErrHostNotVisible) {
		t.Fatalf("unpark by another tenant: %v", err)
	}
	if err := s.UnparkHost(ctx, TenantScope("t1"), "admin", "1"); err != nil {
		t.Fatal(err)
	}
	if ps, err := s.ParkedHostsScoped(ctx, AllScope); err != nil || len(ps) != 0 {
		t.Fatalf("after unpark = %+v %v", ps, err)
	}
	es, err := s.AuditList(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range es {
		seen[e.Action] = true
	}
	if !seen["host_parked"] || !seen["host_unparked"] {
		t.Errorf("audit actions = %v", seen)
	}
}
