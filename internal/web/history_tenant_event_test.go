package web

import (
	"strings"
	"testing"

	"patchsight/internal/store"
)

func TestHistEventTenantIDsOnlyForGlobalScope(t *testing.T) {
	t.Parallel()
	e := store.HistEvent{Kind: "tenant", Subject: "tenant-a-secret", Detail: "tenant-b"}
	r := histEventRowOf(e, false)
	if strings.Contains(r.Detail+r.Subject, "tenant-a-secret") || r.Kind != "tenant changed" {
		t.Fatalf("scoped viewer sees ids: %+v", r)
	}
	if g := histEventRowOf(e, true); !strings.Contains(g.Detail, "tenant-a-secret → tenant-b") {
		t.Fatalf("global view lost the ids: %+v", g)
	}
}
