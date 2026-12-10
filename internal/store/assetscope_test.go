package store

import (
	"context"
	"testing"
)

func TestGetAssetScopedFiltersTenantInSQL(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, _ := reviewStore(t)
	for name, want := range map[string]struct {
		scope Scope
		a, b  bool
	}{
		"all":    {AllScope, true, true},
		"t1":     {TenantScope("t1"), true, false},
		"t2":     {TenantScope("t2"), false, true},
		"t1, t2": {TenantScope("t1", "t2"), true, true},
		"none":   {TenantScope(), false, false},
		"empty":  {Scope{}, false, false},
	} {
		_, oka, err := s.GetAssetScoped(ctx, want.scope, "a")
		if err != nil || oka != want.a {
			t.Errorf("%s: a visible=%v err=%v, want %v", name, oka, err, want.a)
		}
		_, okb, _ := s.GetAssetScoped(ctx, want.scope, "b")
		if okb != want.b {
			t.Errorf("%s: b visible=%v, want %v", name, okb, want.b)
		}
	}
	if _, ok, _ := s.GetAssetScoped(ctx, AllScope, "zz"); ok {
		t.Error("missing asset found")
	}
}
