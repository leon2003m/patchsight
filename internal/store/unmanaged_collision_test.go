package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

// collEnv has a host with a deb package "redis" and a pypi package "redis",
// each with one finding, and one unmanaged file that an admin may confirm as
// a custom "redis".
func collEnv(t *testing.T) *Store {
	t.Helper()
	s := open(t)
	ctx := context.Background()
	err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "a1", ZabbixID: "1", TenantID: "a",
		Packages: []inventory.Package{{Name: "redis", Version: "5", Arch: "amd64", SourceName: "redis", SourceVersion: "5"}},
		Origin:   &inventory.Origins{Known: true},
		Files:    &inventory.Result[string]{Items: []string{"/opt/redis/bin/redis"}}, Procs: &inventory.Result[string]{},
		Lang: &inventory.LangScan{GeneratedAt: time.Now(), Packages: []inventory.LangPackage{{Ecosystem: "pypi", Name: "redis", Version: "4", Path: "/srv/venv", Count: 1}}}}})
	if err != nil {
		t.Fatal(err)
	}
	fs := []Finding{
		{Pkg: "redis", Installed: "5", VulnID: "CVE-2026-1001", Severity: "HIGH", Status: "affected", Title: "t", SourceName: "redis", SourceVersion: "5"},
		{Ecosystem: EcoPyPI, Pkg: "redis", Installed: "4", Path: "/srv/venv", VulnID: "CVE-2026-1002", Severity: "HIGH", Status: "affected", Title: "t"},
	}
	if err := s.SaveScan(ctx, "a1", "h", "db", fs); err != nil {
		t.Fatal(err)
	}
	return s
}

func redisIn() UnmanagedConfirmationInput {
	return UnmanagedConfirmationInput{Host: "a1", Kind: UnmanagedFile, Path: "/opt/redis/bin/redis", Product: "Redis", CPEVendor: "acme", CPEProduct: "redis", Version: "1.0"}
}

// A custom product named like a deb or pypi package does not inherit their
// findings: the findings of the confirmation come from its own CPE match only.
func TestConfirmedCustomNameDoesNotInheritPackageFindings(t *testing.T) {
	t.Parallel()
	s := collEnv(t)
	ctx := context.Background()
	c, err := s.ConfirmUnmanagedScoped(ctx, AllScope, "al", redisIn())
	if err != nil {
		t.Fatal(err)
	}
	if fs, err := s.FindingsOfAssetScoped(ctx, AllScope, c.AssetID()); err != nil || len(fs) != 0 {
		t.Fatalf("custom redis got findings of a package: %+v %v", fs, err)
	}
	pg, err := s.HostSoftwarePageScoped(ctx, AllScope, "a1", HostSoftwareFilter{Origin: OriginUnmanaged}, 0, 50)
	if err != nil || len(pg.Rows) != 1 {
		t.Fatalf("%+v %v", pg.Rows, err)
	}
	if r := pg.Rows[0]; r.Open != 0 || r.Scanned {
		t.Errorf("the custom row must not count the package findings and is not scanned before its NVD fetch: %+v", r)
	}
	// the package rows keep their own findings
	all, err := s.HostSoftwarePageScoped(ctx, AllScope, "a1", HostSoftwareFilter{}, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	n := map[string]int{}
	for _, r := range all.Rows {
		if r.Name == "redis" {
			n[r.Origin] += r.Open
		}
	}
	if n["Distribution"] != 1 || n["pip"] != 1 {
		t.Errorf("deb and pip redis must keep one finding each: %+v", n)
	}
}

func TestCollisionHintsDebAndPyPI(t *testing.T) {
	t.Parallel()
	s := collEnv(t)
	hs, err := s.ConfirmationCollisionsScoped(context.Background(), AllScope, "a1", redisIn())
	if err != nil {
		t.Fatal(err)
	}
	txt := strings.Join(hs, "\n")
	for _, want := range []string{"operating-system package redis", "pypi package redis"} {
		if !strings.Contains(txt, want) {
			t.Errorf("hint missing %q in %q", want, txt)
		}
	}
	// a name that matches nothing gives no hint
	in := redisIn()
	in.Product, in.CPEProduct = "Gate", "gate"
	if hs, _ := s.ConfirmationCollisionsScoped(context.Background(), AllScope, "a1", in); len(hs) != 0 {
		t.Errorf("unexpected hints: %v", hs)
	}
}

func TestCollisionHintsOtherVendor(t *testing.T) {
	t.Parallel()
	s := collEnv(t)
	ctx := context.Background()
	// an asset of the same tenant tracks redislabs:redis
	if err := s.SyncAssets(ctx, []AssetRow{{ID: "rl", TenantID: "a", Kind: "app", Name: "Redis", CPEVendor: "redislabs", CPEProduct: "redis", Version: "7"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveNVD(ctx, "a:redislabs:redis", nil, true); err != nil {
		t.Fatal(err)
	}
	hs, err := s.ConfirmationCollisionsScoped(ctx, AllScope, "a1", redisIn())
	if err != nil {
		t.Fatal(err)
	}
	if txt := strings.Join(hs, "\n"); !strings.Contains(txt, "redislabs") {
		t.Errorf("hint for the other vendor missing: %q", txt)
	}
	// the same vendor is no collision
	in := redisIn()
	in.CPEVendor = "redislabs"
	hs, _ = s.ConfirmationCollisionsScoped(ctx, AllScope, "a1", in)
	if txt := strings.Join(hs, "\n"); strings.Contains(txt, "vendor") {
		t.Errorf("same vendor must not be a hint: %q", txt)
	}
}

func TestCollisionHintsScope(t *testing.T) {
	t.Parallel()
	s := collEnv(t)
	if _, err := s.ConfirmationCollisionsScoped(context.Background(), Scope{}, "a1", redisIn()); err == nil {
		// an empty scope sees no host
		t.Error("host outside the scope must give ErrHostNotVisible")
	}
}

// AllHosts checks every host of the tenant, and the saved-confirmation form
// gives the same hints.
func TestCollisionHintsAllHostsAndSaved(t *testing.T) {
	t.Parallel()
	s := collEnv(t)
	ctx := context.Background()
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "a1", ZabbixID: "1", TenantID: "a", Packages: []inventory.Package{{Name: "redis", Version: "5", Arch: "amd64", SourceName: "redis", SourceVersion: "5"}}, Files: &inventory.Result[string]{Items: []string{"/opt/redis/bin/redis"}}},
		{Name: "a2", ZabbixID: "2", TenantID: "a", Packages: []inventory.Package{{Name: "auth", Version: "1", Arch: "amd64", SourceName: "auth", SourceVersion: "1"}}}}); err != nil {
		t.Fatal(err)
	}
	in := redisIn()
	in.Product, in.CPEProduct, in.AllHosts = "auth", "auth", true
	hs, err := s.ConfirmationCollisionsScoped(ctx, AllScope, "a1", in)
	if err != nil || len(hs) != 1 || !strings.Contains(hs[0], "operating-system package auth") {
		t.Fatalf("%v %v", hs, err)
	}
	in.AllHosts = false
	if hs, _ := s.ConfirmationCollisionsScoped(ctx, AllScope, "a1", in); len(hs) != 0 {
		t.Errorf("a1 has no auth package: %v", hs)
	}
	c, err := s.ConfirmUnmanagedScoped(ctx, AllScope, "al", func() UnmanagedConfirmationInput { i := redisIn(); i.AllHosts = true; return i }())
	if err != nil {
		t.Fatal(err)
	}
	if hs, err := s.ConfirmationCollisionsOfScoped(ctx, AllScope, c); err != nil || len(hs) != 1 {
		t.Errorf("saved confirmation hints: %v %v", hs, err)
	}
}

// The other-vendor hint names only the NVD feeds of the caller's own tenant: a
// feed name of another tenant's asset or confirmation (vendor:product) must not
// show (audit finding: confirmation hint leaks other tenants' product names).
func TestCollisionHintsNoOtherTenantFeedName(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	err := s.ReplaceSnapshot(ctx, []HostSnapshot{
		{Name: "a1", ZabbixID: "1", TenantID: "a", Origin: &inventory.Origins{Known: true}, Files: &inventory.Result[string]{Items: []string{"/opt/x/bin/x"}}, Procs: &inventory.Result[string]{}},
		{Name: "b1", ZabbixID: "2", TenantID: "b", Origin: &inventory.Origins{Known: true}, Files: &inventory.Result[string]{Items: []string{"/opt/y/bin/y"}}, Procs: &inventory.Result[string]{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	// tenant b confirms its product and has an asset; the runner records both NVD feeds
	if _, err := s.ConfirmUnmanagedScoped(ctx, TenantScope("b"), "bob", UnmanagedConfirmationInput{Host: "b1", Kind: UnmanagedFile, Path: "/opt/y/bin/y", Product: "Hidden", CPEVendor: "secretvendor", CPEProduct: "hiddenproduct", Version: "1.0"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SyncAssets(ctx, []AssetRow{{ID: "bx", TenantID: "b", Kind: "app", Name: "X", CPEVendor: "othersecret", CPEProduct: "hiddenproduct", Version: "2"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveAssetFeedFailure(ctx, FeedPrefixNVD+"a:secretvendor:hiddenproduct", "x"); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveNVD(ctx, "a:othersecret:hiddenproduct", nil, true); err != nil {
		t.Fatal(err)
	}
	in := UnmanagedConfirmationInput{Host: "a1", Kind: UnmanagedFile, Path: "/opt/x/bin/x", Product: "Probe", CPEVendor: "probe", CPEProduct: "hiddenproduct", Version: "1.0"}
	hs, err := s.ConfirmationCollisionsScoped(ctx, TenantScope("a"), "a1", in)
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.ConfirmUnmanagedScoped(ctx, TenantScope("a"), "alice", in)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := s.ConfirmationCollisionsOfScoped(ctx, TenantScope("a"), c)
	if err != nil {
		t.Fatal(err)
	}
	for _, txt := range []string{strings.Join(hs, "\n"), strings.Join(saved, "\n")} {
		if strings.Contains(txt, "secretvendor") || strings.Contains(txt, "othersecret") {
			t.Errorf("hint names a vendor of tenant b: %q", txt)
		}
	}
	// tenant b still gets the hint for its own other feed
	inB := UnmanagedConfirmationInput{Host: "b1", Kind: UnmanagedFile, Path: "/opt/y/bin/y", Product: "Hidden", CPEVendor: "secretvendor", CPEProduct: "hiddenproduct", Version: "1.0"}
	hb, err := s.ConfirmationCollisionsScoped(ctx, TenantScope("b"), "b1", inB)
	if err != nil {
		t.Fatal(err)
	}
	if txt := strings.Join(hb, "\n"); !strings.Contains(txt, "othersecret") {
		t.Errorf("own-tenant hint missing: %q", txt)
	}
}
