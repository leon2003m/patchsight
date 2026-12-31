package store

import (
	"context"
	"errors"
	"strings"
	"testing"

	"patchsight/internal/inventory"
)

func confEnv(t *testing.T) *Store {
	t.Helper()
	s := open(t)
	err := s.ReplaceSnapshot(context.Background(), []HostSnapshot{
		{Name: "a1", ZabbixID: "1", TenantID: "a", Files: &inventory.Result[string]{Items: []string{"/opt/x/bin/x", "/opt/y"}}, Procs: &inventory.Result[string]{}},
		{Name: "a2", ZabbixID: "2", TenantID: "a", Files: &inventory.Result[string]{Items: []string{"/opt/x/bin/x"}}, Procs: &inventory.Result[string]{}},
		{Name: "b1", ZabbixID: "3", TenantID: "b", Files: &inventory.Result[string]{Items: []string{"/opt/x/bin/x"}}, Procs: &inventory.Result[string]{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func confIn(host, path string, all bool) UnmanagedConfirmationInput {
	return UnmanagedConfirmationInput{Host: host, Kind: UnmanagedFile, Path: path, AllHosts: all, Product: "X", CPEVendor: "Acme", CPEProduct: "x", Version: "1.2"}
}

func TestConfirmUnmanagedValidation(t *testing.T) {
	t.Parallel()
	s := confEnv(t)
	ctx := context.Background()
	for name, mod := range map[string]func(*UnmanagedConfirmationInput){
		"no product":       func(i *UnmanagedConfirmationInput) { i.Product = " " },
		"no version":       func(i *UnmanagedConfirmationInput) { i.Version = "" },
		"version colon":    func(i *UnmanagedConfirmationInput) { i.Version = "1:2" },
		"vendor colon":     func(i *UnmanagedConfirmationInput) { i.CPEVendor = "a:b" },
		"vendor star":      func(i *UnmanagedConfirmationInput) { i.CPEVendor = "*" },
		"product dash":     func(i *UnmanagedConfirmationInput) { i.CPEProduct = "-" },
		"product space":    func(i *UnmanagedConfirmationInput) { i.CPEProduct = "a b" },
		"bad kind":         func(i *UnmanagedConfirmationInput) { i.Kind = "dir" },
		"empty path":       func(i *UnmanagedConfirmationInput) { i.Path = "" },
		"newline in path":  func(i *UnmanagedConfirmationInput) { i.Path = "/a\nb" },
		"long product":     func(i *UnmanagedConfirmationInput) { i.Product = strings.Repeat("p", 121) },
		"version too long": func(i *UnmanagedConfirmationInput) { i.Version = strings.Repeat("1", 65) },
	} {
		in := confIn("a1", "/opt/x/bin/x", false)
		mod(&in)
		if _, err := s.ConfirmUnmanagedScoped(ctx, AllScope, "al", in); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
	if cs, _ := s.ListUnmanagedConfirmationsScoped(ctx, AllScope); len(cs) != 0 {
		t.Errorf("invalid input was stored: %+v", cs)
	}
}

func TestConfirmUnmanagedLifecycle(t *testing.T) {
	t.Parallel()
	s := confEnv(t)
	ctx := context.Background()
	c, err := s.ConfirmUnmanagedScoped(ctx, AllScope, "alice", confIn("a1", "/opt/x/bin/x", false))
	if err != nil {
		t.Fatal(err)
	}
	if c.CPEVendor != "acme" || c.TenantID != "a" || c.Host != "a1" || c.ConfirmedBy != "alice" {
		t.Errorf("%+v", c)
	}
	// the mirrored asset
	as, _ := s.ListAssetsScoped(ctx, AllScope)
	if len(as) != 1 || as[0].ID != c.AssetID() || as[0].Kind != UnmanagedAssetKind || as[0].Version != "1.2" || as[0].VersionSource != "config" {
		t.Fatalf("asset: %+v", as)
	}
	// SyncAssets of the (empty) assets file leaves it alone
	if err := s.SyncAssets(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if as, _ = s.ListAssetsScoped(ctx, AllScope); len(as) != 1 {
		t.Fatalf("SyncAssets removed the confirmation asset: %+v", as)
	}
	// the same place again is an edit by a second admin: one row, new editor, creator kept
	in := confIn("a1", "/opt/x/bin/x", false)
	in.Version = "1.3"
	c2, err := s.ConfirmUnmanagedScoped(ctx, AllScope, "bob", in)
	if err != nil || c2.ID != c.ID || c2.CreatedBy != "alice" || c2.ConfirmedBy != "bob" {
		t.Fatalf("%+v %v", c2, err)
	}
	cs, _ := s.ListUnmanagedConfirmationsScoped(ctx, AllScope)
	if len(cs) != 1 || cs[0].Version != "1.3" || cs[0].ConfirmedBy != "bob" || cs[0].CreatedBy != "alice" || !cs[0].Present || cs[0].Stale || cs[0].Checked {
		t.Fatalf("%+v", cs)
	}
	// edit by id
	in = UnmanagedConfirmationInput{Product: "X2", CPEVendor: "acme", CPEProduct: "x2", Version: "2.0"}
	if err := s.EditUnmanagedConfirmationScoped(ctx, AllScope, "carol", c.ID, in); err != nil {
		t.Fatal(err)
	}
	got, ok, _ := s.GetUnmanagedConfirmationScoped(ctx, AllScope, c.ID)
	if !ok || got.CPEProduct != "x2" || got.Version != "2.0" || got.Path != "/opt/x/bin/x" || got.ConfirmedBy != "carol" {
		t.Fatalf("%+v", got)
	}
	if as, _ = s.ListAssetsScoped(ctx, AllScope); as[0].CPEProduct != "x2" || as[0].Version != "2.0" {
		t.Errorf("asset not updated: %+v", as)
	}
	// remove
	if err := s.RemoveUnmanagedConfirmationScoped(ctx, AllScope, "carol", c.ID); err != nil {
		t.Fatal(err)
	}
	if as, _ = s.ListAssetsScoped(ctx, AllScope); len(as) != 0 {
		t.Errorf("asset stays: %+v", as)
	}
	if err := s.RemoveUnmanagedConfirmationScoped(ctx, AllScope, "carol", c.ID); !errors.Is(err, ErrNoConfirmation) {
		t.Errorf("second remove: %v", err)
	}
	// audit: confirm, edit, edit, remove; the chain verifies
	au, _ := s.AuditList(ctx, 20)
	var acts []string
	for i := len(au) - 1; i >= 0; i-- {
		acts = append(acts, au[i].Action+":"+au[i].Actor)
	}
	want := "unmanaged_confirm:alice unmanaged_confirm_edit:bob unmanaged_confirm_edit:carol unmanaged_confirm_remove:carol"
	if strings.Join(acts, " ") != want {
		t.Errorf("audit: %v", acts)
	}
	if err := s.Verify(ctx); err != nil {
		t.Error(err)
	}
}

func TestConfirmUnmanagedScope(t *testing.T) {
	t.Parallel()
	s := confEnv(t)
	ctx := context.Background()
	tenantA, tenantB := TenantScope("a"), TenantScope("b")
	// an admin of tenant b cannot confirm on a host of tenant a
	if _, err := s.ConfirmUnmanagedScoped(ctx, tenantB, "bob", confIn("a1", "/opt/x/bin/x", false)); !errors.Is(err, ErrHostNotVisible) {
		t.Fatalf("%v", err)
	}
	// "all hosts" belongs to the tenant of the host, never to another
	c, err := s.ConfirmUnmanagedScoped(ctx, tenantA, "al", confIn("a1", "/opt/x/bin/x", true))
	if err != nil || c.Host != "" || c.TenantID != "a" {
		t.Fatalf("%+v %v", c, err)
	}
	if cs, _ := s.ListUnmanagedConfirmationsScoped(ctx, tenantB); len(cs) != 0 {
		t.Errorf("tenant b sees %+v", cs)
	}
	if _, ok, _ := s.GetUnmanagedConfirmationScoped(ctx, tenantB, c.ID); ok {
		t.Error("tenant b reads it")
	}
	if err := s.RemoveUnmanagedConfirmationScoped(ctx, tenantB, "bob", c.ID); !errors.Is(err, ErrNoConfirmation) {
		t.Errorf("tenant b removes: %v", err)
	}
	if err := s.EditUnmanagedConfirmationScoped(ctx, tenantB, "bob", c.ID, confIn("", "", false)); !errors.Is(err, ErrNoConfirmation) {
		t.Errorf("tenant b edits: %v", err)
	}
	// it covers a2 but not b1
	for host, n := range map[string]int{"a1": 1, "a2": 1} {
		cs, err := s.HostUnmanagedConfirmationsScoped(ctx, tenantA, host)
		if err != nil || len(cs) != n || !cs[0].Present {
			t.Errorf("%s: %+v %v", host, cs, err)
		}
	}
	if cs, err := s.HostUnmanagedConfirmationsScoped(ctx, AllScope, "b1"); err != nil || len(cs) != 0 {
		t.Errorf("b1: %+v %v", cs, err)
	}
	if _, err := s.HostUnmanagedConfirmationsScoped(ctx, tenantB, "a1"); !errors.Is(err, ErrHostNotVisible) {
		t.Errorf("%v", err)
	}
}

// The software page: an unconfirmed entry is not covered; a confirmed one is
// covered only after the NVD data of its product was fetched, and its findings
// are counted.
func TestHostSoftwareConfirmedRows(t *testing.T) {
	t.Parallel()
	s := confEnv(t)
	ctx := context.Background()
	rows := func() map[string]SoftwareRow {
		pg, err := s.HostSoftwarePageScoped(ctx, AllScope, "a1", HostSoftwareFilter{Origin: OriginUnmanaged}, 0, 50)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]SoftwareRow{}
		for _, r := range pg.Rows {
			m[r.Path] = r
		}
		return m
	}
	if r := rows(); len(r) != 2 || r["/opt/x/bin/x"].Scanned || r["/opt/y"].Scanned {
		t.Fatalf("unconfirmed rows must be not scanned: %+v", r)
	}
	c, err := s.ConfirmUnmanagedScoped(ctx, AllScope, "al", confIn("a1", "/opt/x/bin/x", false))
	if err != nil {
		t.Fatal(err)
	}
	if r := rows(); r["/opt/x/bin/x"].Scanned || r["/opt/x/bin/x"].Version != "1.2" || r["/opt/y"].Scanned {
		t.Fatalf("not matched yet: %+v", r)
	}
	if err := s.SaveNVD(ctx, "a:acme:x", nil, true); err != nil {
		t.Fatal(err)
	}
	matchAll(t, s)
	if r := rows(); !r["/opt/x/bin/x"].Scanned || r["/opt/x/bin/x"].Open != 0 || r["/opt/y"].Scanned {
		t.Fatalf("confirmed, matched, no CVEs: %+v", r)
	}
	err = s.ReplaceAssetFindings(ctx, c.AssetID(), []AssetFinding{{AssetID: c.AssetID(), VulnID: "CVE-2026-1", Source: "nvd", State: AssetAffected, Severity: "HIGH"},
		{AssetID: c.AssetID(), VulnID: "CVE-2026-2", Source: "nvd", State: AssetInfo, Severity: "LOW"}})
	if err != nil {
		t.Fatal(err)
	}
	if r := rows(); r["/opt/x/bin/x"].Open != 1 || r["/opt/x/bin/x"].Worst != 1 {
		t.Fatalf("open count: %+v", r)
	}
	// a confirmation for host a1 does not cover the same path on a2
	pg, _ := s.HostSoftwarePageScoped(ctx, AllScope, "a2", HostSoftwareFilter{Origin: OriginUnmanaged}, 0, 50)
	if len(pg.Rows) != 1 || pg.Rows[0].Scanned {
		t.Errorf("a2: %+v", pg.Rows)
	}
}

func TestStaleConfirmationNeedsDeliveredList(t *testing.T) {
	t.Parallel()
	s := confEnv(t)
	ctx := context.Background()
	c, err := s.ConfirmUnmanagedScoped(ctx, AllScope, "al", confIn("a1", "/opt/y", false))
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := s.StaleUnmanagedAssets(ctx); len(st) != 0 {
		t.Fatalf("%v", st)
	}
	// the path is gone, the list is delivered: stale
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "a1", ZabbixID: "1", TenantID: "a", Files: &inventory.Result[string]{Items: []string{"/opt/z"}}}}); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.StaleUnmanagedAssets(ctx); !st[c.AssetID()] {
		t.Fatalf("not stale: %v", st)
	}
	// the host stops delivering the list: unknown, not stale
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "a1", ZabbixID: "1", TenantID: "a"}}); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.StaleUnmanagedAssets(ctx); len(st) != 0 {
		t.Fatalf("stale without a list: %v", st)
	}
}

// A confirmed AND matched entry is covered: the memoised counts (host list and
// the overview's coverage) drop; confirmed but unmatched stays not covered; the
// count rises again when the confirmation goes.
func TestConfirmedMatchedUnmanagedCounts(t *testing.T) {
	t.Parallel()
	s := confEnv(t)
	ctx := context.Background()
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
	check := func(want int, why string) {
		t.Helper()
		if l, o := counts(); l != want || o != want {
			t.Fatalf("%s: list=%d overview=%d, want %d", why, l, o, want)
		}
	}
	check(2, "unconfirmed")
	c, err := s.ConfirmUnmanagedScoped(ctx, AllScope, "al", confIn("a1", "/opt/x/bin/x", false))
	if err != nil {
		t.Fatal(err)
	}
	check(2, "confirmed, not matched")
	if err := s.SaveNVD(ctx, "a:acme:x", nil, true); err != nil {
		t.Fatal(err)
	}
	check(2, "confirmed, fetched, not matched")
	matchAll(t, s)
	check(1, "confirmed and matched")
	if err := s.RemoveUnmanagedConfirmationScoped(ctx, AllScope, "al", c.ID); err != nil {
		t.Fatal(err)
	}
	check(2, "confirmation removed")
	// a new confirmation is not covered until the match ran, also when the feed is already there
	if _, err := s.ConfirmUnmanagedScoped(ctx, AllScope, "al", confIn("a1", "/opt/x/bin/x", false)); err != nil {
		t.Fatal(err)
	}
	check(2, "confirmed with data present, not matched")
	matchAll(t, s)
	check(1, "confirmed with data present")
}
