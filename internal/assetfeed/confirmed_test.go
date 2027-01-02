package assetfeed

import (
	"context"
	"testing"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

func snapWith(files ...string) []store.HostSnapshot {
	return []store.HostSnapshot{{Name: "web1", ZabbixID: "1", TenantID: "default",
		Files: &inventory.Result[string]{Items: files}, Procs: &inventory.Result[string]{}}}
}

// A confirmed product gets its CVEs through the asset matcher; when the path
// disappears from the host the findings close, and the confirmation stays.
func TestConfirmedUnmanagedMatchesAndGoesStale(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	if err := e.st.ReplaceSnapshot(ctx, snapWith("/opt/gate/bin/gated")); err != nil {
		t.Fatal(err)
	}
	c, err := e.st.ConfirmUnmanagedScoped(ctx, store.AllScope, "alice", store.UnmanagedConfirmationInput{
		Host: "web1", Kind: store.UnmanagedFile, Path: "/opt/gate/bin/gated", Product: "Gate", CPEVendor: "acme", CPEProduct: "gate", Version: "2.5"})
	if err != nil {
		t.Fatal(err)
	}
	e.fake.body = nvdJSON(2, cve("CVE-2026-1111", 7.5, "2.0", "3.0"), cve("CVE-2026-2222", 9.8, "5.0", "6.0"))
	e.r.Once(ctx)
	fs := findings(t, e)
	got, ok := fs[c.AssetID()+"/CVE-2026-1111/nvd"]
	if !ok || got.State != store.AssetAffected {
		t.Fatalf("confirmed product 2.5 should be affected by CVE-2026-1111: %+v", fs)
	}
	if _, ok := fs[c.AssetID()+"/CVE-2026-2222/nvd"]; ok {
		t.Errorf("version 2.5 is outside the second range: %+v", fs)
	}
	// the confirmation is a "checked" one with an open finding now
	cs, err := e.st.ListUnmanagedConfirmationsScoped(ctx, store.AllScope)
	if err != nil || len(cs) != 1 || !cs[0].Checked || cs[0].Open != 1 || cs[0].Stale || !cs[0].Present {
		t.Fatalf("%+v %v", cs, err)
	}

	// the path is gone and the host delivered a current list: stale, findings close
	if err := e.st.ReplaceSnapshot(ctx, snapWith("/opt/other")); err != nil {
		t.Fatal(err)
	}
	e.r.Once(ctx)
	if fs := findings(t, e); len(fs) != 0 {
		t.Errorf("findings of a stale confirmation stay open: %+v", fs)
	}
	cs, _ = e.st.ListUnmanagedConfirmationsScoped(ctx, store.AllScope)
	if len(cs) != 1 || !cs[0].Stale || cs[0].Present {
		t.Fatalf("confirmation must stay, marked stale: %+v", cs)
	}

	// the software is back: the findings come back
	if err := e.st.ReplaceSnapshot(ctx, snapWith("/opt/gate/bin/gated")); err != nil {
		t.Fatal(err)
	}
	e.r.Once(ctx)
	if fs := findings(t, e); len(fs) != 1 {
		t.Errorf("findings after the path returned: %+v", fs)
	}
}

// A host that did not deliver its list is not proof that the path is gone.
func TestConfirmedUnmanagedNotStaleWithoutList(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	if err := e.st.ReplaceSnapshot(ctx, snapWith("/opt/gate/bin/gated")); err != nil {
		t.Fatal(err)
	}
	c, err := e.st.ConfirmUnmanagedScoped(ctx, store.AllScope, "alice", store.UnmanagedConfirmationInput{
		Host: "web1", Kind: store.UnmanagedFile, Path: "/opt/gate/bin/gated", Product: "Gate", CPEVendor: "acme", CPEProduct: "gate", Version: "2.5"})
	if err != nil {
		t.Fatal(err)
	}
	e.fake.body = nvdJSON(1, cve("CVE-2026-1111", 7.5, "2.0", "3.0"))
	e.r.Once(ctx)
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "web1", ZabbixID: "1", TenantID: "default"}}); err != nil {
		t.Fatal(err)
	}
	e.r.Once(ctx)
	if _, ok := findings(t, e)[c.AssetID()+"/CVE-2026-1111/nvd"]; !ok {
		t.Error("an undelivered list closed the findings")
	}
	// removing the confirmation removes the asset and its findings
	if err := e.st.RemoveUnmanagedConfirmationScoped(ctx, store.AllScope, "alice", c.ID); err != nil {
		t.Fatal(err)
	}
	if fs := findings(t, e); len(fs) != 0 {
		t.Errorf("%+v", fs)
	}
}
