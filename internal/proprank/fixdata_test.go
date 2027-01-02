package proprank

import (
	"context"
	"strings"
	"testing"

	"patchsight/internal/fixplan"
	"patchsight/internal/store"
)

func TestFixDataSummary(t *testing.T) {
	kernelOnly := prop(1, "2026-11-01T00:00:00Z", kernelT("CVE-K"))
	kernelOnly.Host = "H"
	ctx := context.Background()
	l := containerLister{fakeLister: fakeLister{}, virt: map[string]string{"H": "lxc"}}
	fd := FixDataOf(ctx, l, []store.Proposal{kernelOnly})
	if got := fd.Summary(kernelOnly); !strings.Contains(got, "without effect (container)") {
		t.Errorf("container: %q", got)
	}
	// no store data (a Lister without the optional parts, or no proposals): the plain text
	plain := fixplan.Summary(kernelOnly.Targets)
	if fd := FixDataOf(ctx, fakeLister{}, []store.Proposal{kernelOnly}); fd != nil || fd.Summary(kernelOnly) != plain {
		t.Errorf("no data: %v %q", fd, fd.Summary(kernelOnly))
	}
	if fd := FixDataOf(ctx, l, nil); fd != nil || fd.Summary(kernelOnly) != plain {
		t.Errorf("no proposals: %v", fd)
	}
}
