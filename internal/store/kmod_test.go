package store

import (
	"context"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

func kmodScan(t *testing.T, mods ...inventory.KmodModule) inventory.KmodScan {
	t.Helper()
	k := inventory.KmodScan{Modules: mods, GeneratedAt: time.Date(2026, 12, 9, 3, 0, 0, 0, time.UTC)}
	for i := range k.Modules {
		m := &k.Modules[i]
		m.OutOfTree = inventory.ModuleOutOfTree(m.Taint, m.Path, m.Owner)
	}
	return k
}

func kmodRows(t *testing.T, s *Store, host string) map[string]SoftwareRow {
	t.Helper()
	pg, err := s.HostSoftwarePageScoped(context.Background(), AllScope, host, HostSoftwareFilter{Origin: OriginUnmanaged}, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]SoftwareRow{}
	for _, r := range pg.Rows {
		if r.Kind == "kmod" {
			m[r.Name] = r
		}
	}
	return m
}

// An out-of-tree module that no package owns is shown on the host, is not scanned and is counted as
// not covered. In-tree modules and modules that a package owns are not listed. A confirmation with the
// NVD data of its product covers it.
func TestKmodOutOfTreeNotCovered(t *testing.T) {
	t.Parallel()
	s := confEnv(t)
	ctx := context.Background()
	scan := kmodScan(t,
		inventory.KmodModule{Name: "ext4", Path: "/lib/modules/6/kernel/fs/ext4.ko"},
		inventory.KmodModule{Name: "vendornic", Version: "1.2", Path: "/lib/modules/6/updates/vendornic.ko", Taint: "OE"},
		inventory.KmodModule{Name: "zfs", Version: "2.1", Path: "/lib/modules/6/updates/dkms/zfs.ko", Taint: "OE", Owner: "zfs-dkms"},
	)
	scan.DKMS = []inventory.KmodDKMS{{Name: "zfs", Version: "2.1", Kernel: "6", Arch: "x86_64", State: "installed"}}
	scan.NICs = []inventory.KmodNIC{{Iface: "eno1", Driver: "vendornic"}}
	if err := s.RecordKmodScan(ctx, "a1", scan, time.Now()); err != nil {
		t.Fatal(err)
	}
	r := kmodRows(t, s, "a1")
	if len(r) != 1 || r["vendornic"].Scanned || r["vendornic"].Version != "1.2" || r["vendornic"].Path != "/lib/modules/6/updates/vendornic.ko" {
		t.Fatalf("rows %+v", r)
	}
	counts := func() (int, int) {
		hs, err := s.ListHostsScoped(ctx, AllScope)
		if err != nil {
			t.Fatal(err)
		}
		var list int
		for _, h := range hs {
			if h.Name == "a1" {
				list = h.UnmanagedFiles
			}
		}
		d, ok, err := s.GetHostScoped(ctx, AllScope, "a1")
		if err != nil || !ok {
			t.Fatal(err, ok)
		}
		return list, d.Coverage.UnmanagedFiles
	}
	// two unmanaged files of the fixture plus the module
	if l, o := counts(); l != 3 || o != 3 {
		t.Fatalf("not covered: list=%d overview=%d, want 3", l, o)
	}
	in := UnmanagedConfirmationInput{Host: "a1", Kind: UnmanagedKmod, Path: "vendornic", Product: "Vendor NIC driver", CPEVendor: "vendor", CPEProduct: "nic_driver", Version: "1.2"}
	if _, err := s.ConfirmUnmanagedScoped(ctx, AllScope, "al", in); err != nil {
		t.Fatal(err)
	}
	if l, _ := counts(); l != 3 {
		t.Fatalf("confirmed, not matched yet, still not covered: %d", l)
	}
	if err := s.SaveNVD(ctx, "a:vendor:nic_driver", nil, true); err != nil {
		t.Fatal(err)
	}
	matchAll(t, s)
	if r := kmodRows(t, s, "a1"); !r["vendornic"].Scanned {
		t.Fatalf("matched: %+v", r)
	}
	if l, o := counts(); l != 2 || o != 2 {
		t.Fatalf("matched: list=%d overview=%d, want 2", l, o)
	}
	// the confirmation shows as present, not stale
	cs, err := s.ListUnmanagedConfirmationsScoped(ctx, AllScope)
	if err != nil || len(cs) != 1 || !cs[0].Present || cs[0].Stale {
		t.Fatalf("confirmation state %+v %v", cs, err)
	}
}

// A host whose list is no longer usable shows no module as current and is listed as not covered.
func TestKmodGap(t *testing.T) {
	t.Parallel()
	s := confEnv(t)
	ctx := context.Background()
	scan := kmodScan(t, inventory.KmodModule{Name: "v4l2loopback", Taint: "OE"})
	if err := s.RecordKmodScan(ctx, "a1", scan, time.Now()); err != nil {
		t.Fatal(err)
	}
	if len(kmodRows(t, s, "a1")) != 1 {
		t.Fatal("module not listed")
	}
	if n, err := s.RecordKmodGaps(ctx, map[string]string{"a1": "the list on the host is older than the limit"}, time.Now()); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if len(kmodRows(t, s, "a1")) != 0 {
		t.Error("old list shown as current")
	}
	if g, err := s.KmodNotCovered(ctx); err != nil || len(g) != 1 || g[0].Host != "a1" {
		t.Errorf("gaps %+v %v", g, err)
	}
	times, _ := s.KmodScanTimes(ctx)
	if len(times) != 0 {
		t.Errorf("gap host has a scan time: %v", times)
	}
	if err := s.PruneKmodHosts(ctx, map[string]bool{}); err != nil {
		t.Fatal(err)
	}
	if g, _ := s.KmodNotCovered(ctx); len(g) != 0 {
		t.Errorf("not pruned: %+v", g)
	}
}

// A system container reports the modules of the host kernel. They are stored, but the container is not
// marked as not covered for them (the hypervisor reports them). An application container, an unknown
// type and an old agent (no type) keep the strict rule.
func TestKmodContainerHostKernelModules(t *testing.T) {
	t.Parallel()
	s := confEnv(t)
	ctx := context.Background()
	var snaps []HostSnapshot
	for _, h := range []string{"c-lxc", "c-nspawn", "c-docker", "c-none"} {
		snaps = append(snaps, HostSnapshot{Name: h, ZabbixID: h, TenantID: "a", Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{}})
	}
	if err := s.ReplaceSnapshot(ctx, snaps); err != nil {
		t.Fatal(err)
	}
	for host, c := range map[string]string{"c-lxc": "lxc", "c-nspawn": "systemd-nspawn", "c-docker": "docker", "c-none": ""} {
		scan := kmodScan(t, inventory.KmodModule{Name: "vendornic", Version: "1.2", Path: "/lib/modules/6/updates/vendornic.ko", Taint: "OE"})
		scan.Container = c
		if err := s.RecordKmodScan(ctx, host, scan, time.Now()); err != nil {
			t.Fatal(err)
		}
		n := 0
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM kmod_modules WHERE host=?1`, host).Scan(&n); err != nil || n != 1 {
			t.Fatalf("%s: modules stored %d %v", host, n, err)
		}
		oot := len(kmodRows(t, s, host))
		strict := c == "docker" || c == ""
		if (oot == 1) != strict {
			t.Errorf("%s (%q): out-of-tree rows %d, strict=%v", host, c, oot, strict)
		}
	}
}
