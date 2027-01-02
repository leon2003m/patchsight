package store

import (
	"context"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

var fwT0 = time.Date(2026, 12, 6, 3, 0, 0, 0, time.UTC)

func fwScan(at time.Time, errs []string, items ...inventory.FirmwareItem) inventory.FirmwareScan {
	return inventory.FirmwareScan{Format: 1, GeneratedAt: at, Items: items, Errors: errs, System: inventory.FirmwareSystem{Vendor: "Dell Inc.", Product: "PowerEdge R740"}}
}

func fwItem(kind, id, version string) inventory.FirmwareItem {
	return inventory.FirmwareItem{Kind: kind, ID: id, Name: kind + " " + id, Vendor: "Dell Inc.", Model: "R740", Version: version, Date: "2023-04-12", Source: "dmi"}
}

func fwHosts(t *testing.T, s *Store, names ...string) {
	t.Helper()
	var hs []HostSnapshot
	for i, n := range names {
		hs = append(hs, HostSnapshot{Name: n, ZabbixID: string(rune('1' + i))})
	}
	if err := s.ReplaceSnapshot(context.Background(), hs); err != nil {
		t.Fatal(err)
	}
}

func TestFirmwareRecordHistoryAndRemoval(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	fwHosts(t, s, "h1")
	n, err := s.RecordFirmwareScan(ctx, "h1", fwScan(fwT0, nil, fwItem("bios", "bios", "2.17"), fwItem("nic", "eno1", "1.0")), fwT0)
	if err != nil || n != 2 {
		t.Fatalf("first scan: n=%d err=%v", n, err)
	}
	// same scan again: no history
	if n, _ = s.RecordFirmwareScan(ctx, "h1", fwScan(fwT0.Add(24*time.Hour), nil, fwItem("bios", "bios", "2.17"), fwItem("nic", "eno1", "1.0")), fwT0); n != 0 {
		t.Errorf("unchanged scan wrote %d changes", n)
	}
	// BIOS updated, NIC gone
	if n, err = s.RecordFirmwareScan(ctx, "h1", fwScan(fwT0.Add(48*time.Hour), nil, fwItem("bios", "bios", "2.18.1")), fwT0); err != nil || n != 2 {
		t.Fatalf("update: n=%d err=%v", n, err)
	}
	ch, err := s.FirmwareChanges(ctx, AllScope, "h1", 10)
	if err != nil || len(ch) != 4 {
		t.Fatalf("changes %v %v", ch, err)
	}
	var upd *FirmwareChange
	for i := range ch {
		if ch[i].Kind == "bios" && ch[i].OldVersion == "2.17" {
			upd = &ch[i]
		}
	}
	if upd == nil || upd.NewVersion != "2.18.1" || upd.Time != "2026-12-08T03:00:00Z" {
		t.Errorf("update entry %+v", upd)
	}
	h, rows, ok, err := s.FirmwareHostDetail(ctx, AllScope, "h1")
	if err != nil || !ok || h.Status != FirmwareHostOK || len(rows) != 1 || rows[0].Version != "2.18.1" || rows[0].FirstSeen != "2026-12-06T03:00:00Z" {
		t.Errorf("detail %+v %+v ok=%v err=%v", h, rows, ok, err)
	}
}

func TestFirmwareFailedPartIsNoRemoval(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	fwHosts(t, s, "h1")
	if _, err := s.RecordFirmwareScan(ctx, "h1", fwScan(fwT0, nil, fwItem("bios", "bios", "1"), fwItem("nic", "eno1", "1.0")), fwT0); err != nil {
		t.Fatal(err)
	}
	n, err := s.RecordFirmwareScan(ctx, "h1", fwScan(fwT0.Add(time.Hour), []string{"nic: ethtool not installed, NIC firmware not read"}, fwItem("bios", "bios", "1")), fwT0)
	if err != nil || n != 0 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if _, rows, _, _ := s.FirmwareHostDetail(ctx, AllScope, "h1"); len(rows) != 2 {
		t.Errorf("a NIC that ethtool could not read was removed: %d rows", len(rows))
	}
}

func TestFirmwareCoverageNeverUpToDateWithoutData(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	fwHosts(t, s, "ok1", "vm1", "old1", "silent1")
	if _, err := s.RecordFirmwareScan(ctx, "ok1", fwScan(fwT0, nil, fwItem("bios", "bios", "1")), fwT0); err != nil {
		t.Fatal(err)
	}
	vm := fwScan(fwT0, nil)
	vm.Virtual = "kvm"
	if _, err := s.RecordFirmwareScan(ctx, "vm1", vm, fwT0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordFirmwareScan(ctx, "old1", fwScan(fwT0, nil, fwItem("bios", "bios", "7")), fwT0); err != nil {
		t.Fatal(err)
	}
	if n, err := s.RecordFirmwareGaps(ctx, map[string]string{"old1": "too old"}, fwT0); err != nil || n != 1 {
		t.Fatalf("gaps n=%d err=%v", n, err)
	}
	if n, _ := s.RecordFirmwareGaps(ctx, map[string]string{"old1": "too old"}, fwT0); n != 0 {
		t.Error("same gap written twice")
	}
	c, err := s.FirmwareCoverage(ctx, AllScope)
	if err != nil || c.Hosts != 4 || c.Reporting != 1 || c.Virtual != 1 || c.NotCovered != 2 {
		t.Errorf("coverage %+v %v", c, err)
	}
	gaps, _ := s.FirmwareNotCovered(ctx, AllScope, 10)
	if len(gaps) != 2 || gaps[0].Host != "old1" || gaps[0].Reason != "too old" || gaps[1].Host != "silent1" || gaps[1].Reason != firmwareNoItemReason {
		t.Errorf("gaps %+v", gaps)
	}
	// the stale host's components are not listed as current; the VM has none
	pg, err := s.ListFirmware(ctx, AllScope, FirmwareFilter{}, FirmwareSort{}, CryptoPage{Limit: 50})
	if err != nil || pg.Total != 1 || pg.Rows[0].Host != "ok1" {
		t.Errorf("list %+v %v", pg, err)
	}
	times, _ := s.FirmwareScanTimes(ctx)
	if len(times) != 2 || times["ok1"] == "" {
		t.Errorf("scan times %v", times)
	}
	// a tenant scope with no host sees nothing
	if c, _ := s.FirmwareCoverage(ctx, TenantScope("nobody")); c.Hosts != 0 {
		t.Errorf("tenant scope coverage %+v", c)
	}
	if pg, _ := s.ListFirmware(ctx, TenantScope("nobody"), FirmwareFilter{}, FirmwareSort{}, CryptoPage{}); pg.Total != 0 {
		t.Errorf("tenant scope list %d", pg.Total)
	}
	// pruning a host that left the inventory
	if err := s.PruneFirmwareHosts(ctx, map[string]bool{"ok1": true}); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, _ := s.FirmwareHostDetail(ctx, AllScope, "vm1"); ok {
		t.Error("pruned host still there")
	}
}

func TestFirmwareListFilterSortPage(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	fwHosts(t, s, "a", "b", "c")
	for i, h := range []string{"a", "b", "c"} {
		bios := fwItem("bios", "bios", []string{"2.9", "2.10", "2.18"}[i])
		bios.Vendor = []string{"Dell Inc.", "HPE", "dell inc."}[i]
		bios.Date = []string{"2022-01-01", "2023-01-01", "2024-01-01"}[i]
		if _, err := s.RecordFirmwareScan(ctx, h, fwScan(fwT0, nil, bios, fwItem("nic", "eno1", "5.0")), fwT0); err != nil {
			t.Fatal(err)
		}
	}
	list := func(f FirmwareFilter, key string, desc bool, pg CryptoPage) CryptoRowsPage[FirmwareRow] {
		t.Helper()
		p, err := s.ListFirmware(ctx, AllScope, f, FirmwareSort{Key: key, Desc: desc}, pg)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if p := list(FirmwareFilter{Vendor: "DELL", Kind: "bios"}, "", false, CryptoPage{}); p.Total != 2 {
		t.Errorf("vendor filter case-insensitive: %d", p.Total)
	}
	if p := list(FirmwareFilter{Version: "2.1"}, "", false, CryptoPage{}); p.Total != 2 {
		t.Errorf("version substring: %d", p.Total)
	}
	if p := list(FirmwareFilter{Host: "b"}, "", false, CryptoPage{}); p.Total != 2 {
		t.Errorf("host filter: %d", p.Total)
	}
	if p := list(FirmwareFilter{Model: "100%_"}, "", false, CryptoPage{}); p.Total != 0 {
		t.Errorf("wildcards act as text: %d", p.Total)
	}
	for _, c := range []struct {
		key   string
		desc  bool
		first string
	}{
		{FirmwareSortHost, true, "c"}, {FirmwareSortDate, true, "c"}, {FirmwareSortDate, false, "a"},
		{FirmwareSortVendor, false, "a"}, {FirmwareSortVendor, true, "b"}, {FirmwareSortVersion, false, "b"},
	} {
		p := list(FirmwareFilter{Kind: "bios"}, c.key, c.desc, CryptoPage{})
		if len(p.Rows) != 3 || p.Rows[0].Host != c.first {
			t.Errorf("sort %s desc=%v: first %v", c.key, c.desc, p.Rows)
		}
	}
	if p := list(FirmwareFilter{}, FirmwareSortComponent, false, CryptoPage{}); p.Rows[0].Kind != "bios" || p.Rows[5].Kind != "nic" {
		t.Errorf("component sort %v", p.Rows)
	}
	if p := list(FirmwareFilter{}, FirmwareSortHost, false, CryptoPage{Limit: 2, Offset: 4}); p.Total != 6 || len(p.Rows) != 2 || p.Rows[0].Host != "c" {
		t.Errorf("paging total=%d rows=%v", p.Total, p.Rows)
	}
}

// The list shows only hosts of the inventory, the same hosts the header count (FirmwareCoverage) counts.
func TestFirmwareListMatchesCoverageHosts(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	fwHosts(t, s, "in1")
	for _, h := range []string{"in1", "gone1"} {
		if _, err := s.RecordFirmwareScan(ctx, h, fwScan(fwT0, nil, fwItem("bios", "bios", "1")), fwT0); err != nil {
			t.Fatal(err)
		}
	}
	c, _ := s.FirmwareCoverage(ctx, AllScope)
	pg, err := s.ListFirmware(ctx, AllScope, FirmwareFilter{}, FirmwareSort{}, CryptoPage{Limit: 50})
	if err != nil || c.Reporting != 1 || pg.Total != 1 || pg.Rows[0].Host != "in1" {
		t.Errorf("coverage %+v list %+v %v", c, pg, err)
	}
}
