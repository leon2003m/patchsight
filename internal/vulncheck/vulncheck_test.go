package vulncheck

import (
	"context"
	"strings"
	"testing"

	"patchsight/internal/store"
)

// gapStore answers the three calls Gaps and Prepare make; any other call panics (nil interface).
type gapStore struct {
	Store
	hosts []store.HostStatus
}

func (g gapStore) HostStatusScoped(context.Context, store.Scope) ([]store.HostStatus, error) {
	return g.hosts, nil
}
func (g gapStore) NotCoveredAppsScoped(context.Context, store.Scope) ([]store.AppInstance, error) {
	return nil, nil
}
func (g gapStore) ListOpenProposalsScoped(context.Context, store.Scope, int) ([]store.Proposal, error) {
	return nil, nil
}

// A host with an OS that PatchSight cannot match is a coverage gap with the reason "OS not supported",
// also when its (old) scan says ok and has no findings: a "not found" is never "safe" for it.
func TestGapsListUnsupportedOS(t *testing.T) {
	zero := &store.Severities{}
	c := &Checker{Store: gapStore{hosts: []store.HostStatus{
		{Name: "ok1", ScanState: store.ScanOK, Findings: zero, CoverageState: store.StateOK},
		{Name: "gentoo1", ScanState: store.ScanOK, Findings: zero, OSPretty: "Gentoo\x07 Linux", OSUnsupported: true, CoverageState: store.StateOSUnsupported},
		{Name: "bsd1", ScanState: store.ScanFailed, OSPretty: "FreeBSD 14.1-RELEASE", OSUnsupported: true, CoverageState: store.StateOSUnsupported},
	}}}
	g, err := c.Gaps(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if g.HostsTotal != 3 || g.HostsNotOK != 2 || len(g.Hosts) != 2 {
		t.Fatalf("%+v", g)
	}
	for _, h := range g.Hosts {
		if h.Coverage != store.StateOSUnsupported || !strings.HasPrefix(h.Reason, "not covered: OS not supported (") || !strings.Contains(h.Reason, "not clean") {
			t.Errorf("%+v", h)
		}
	}
	if strings.ContainsRune(g.Hosts[0].Reason, '\x07') {
		t.Error("control character of the OS name reached the reason")
	}
	txt := g.Text()
	if !strings.Contains(txt, "gentoo1 (OS not supported)") || !strings.Contains(txt, "bsd1 (OS not supported)") || !strings.Contains(txt, "does NOT mean safe") {
		t.Errorf("caveat: %s", txt)
	}
	// a not_found answer carries the same caveat
	cov, err := c.Coverage(context.Background())
	if err != nil || cov.HostsNotOK != 2 {
		t.Fatalf("%+v %v", cov, err)
	}
}
