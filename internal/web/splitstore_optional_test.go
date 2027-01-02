package web

import (
	"context"
	"testing"

	"patchsight/internal/store"
)

func TestSplitStoreOptionalReadsReturnErrorsWhenUnsupported(t *testing.T) {
	s := splitStore{}
	ctx := context.Background()
	if _, err := s.HostApts(ctx, nil); err == nil {
		t.Fatal("HostApts succeeded without an optional reader")
	}
	if _, err := s.HostVirtContainers(ctx, nil); err == nil {
		t.Fatal("HostVirtContainers succeeded without an optional reader")
	}
	if _, _, _, err := s.HostsOrderPage(ctx, store.Scope{}, store.HostOrder{}); err == nil {
		t.Fatal("HostsOrderPage succeeded without an optional reader")
	}
}
