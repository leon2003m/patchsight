package store

import (
	"context"
	"fmt"
	"slices"
	"time"
)

// The start page ("/") reads the host rows and the per-host status once: the same rollups
// as the host list, no extra scan of the findings.

// Online reports whether the host reports. A host is offline when the package list of its
// last inventory is older than MaxItemAge (24 hours), missing or unusable: the same test
// that marks the item stale for the Data column (ageStale).
func (h HostSummary) Online() bool { return !slices.Contains(h.StaleItems, keyPackages) }

// Fleet filters of the host list ("state=" of /hosts) and the tiles of the start page.
const (
	StateFilterOnline     = "online"
	StateFilterOffline    = "offline"
	StateFilterNotScanned = "notscanned"
	StateFilterActNow     = "actnow"
	StateFilterUpdates    = "updates"
	StateFilterNotFull    = "notfull"
)

// StateFilters lists the accepted values of the host list filter.
var StateFilters = []string{StateFilterOnline, StateFilterOffline, StateFilterNotScanned, StateFilterActNow, StateFilterUpdates, StateFilterNotFull}

// MatchesState reports whether the host belongs to the fleet group f ("" matches every host).
func (h HostSummary) MatchesState(f string) bool {
	switch f {
	case StateFilterOnline:
		return h.Online()
	case StateFilterOffline:
		return !h.Online()
	case StateFilterNotScanned:
		return !h.Scanned
	case StateFilterActNow:
		return h.ActNow > 0
	case StateFilterUpdates:
		// as the start page counts: a partial or old list is unknown, not a count
		return h.UpdatesKnown() && h.Upgradable > 0
	case StateFilterNotFull:
		// Fresh data can still include items outside the scan.
		return !h.Scanned || len(h.ScanLimits) > 0 || h.NotCovered() > 0 || h.DataState() != "fresh" || (h.Rollout != RolloutOK && h.Rollout != RolloutScriptsWaiting)
	}
	return true
}

// setActNow copies the act-now count of the status rows to the host rows (a host that was
// never scanned has none: 0).
func setActNow(hosts []HostSummary, st []HostStatus) {
	by := make(map[string]int, len(st))
	for _, h := range st {
		if h.ActNow != nil {
			by[h.Name] = *h.ActNow
		}
	}
	for i := range hosts {
		hosts[i].ActNow = by[hosts[i].Name]
	}
}

// StartPage is the data of the start page.
type StartPage struct {
	// Hosts are the host rows in scope; ActNow is filled.
	Hosts []HostSummary
	// OpenProposals counts the active proposals, AwaitingApproval those in state open.
	OpenProposals, AwaitingApproval int
	// RolloutFailed counts the hosts whose latest proposal ended in state failed.
	RolloutFailed int
}

// StartPageScoped reads the host rows and the status rows of sc once.
func (s *Store) StartPageScoped(ctx context.Context, sc Scope) (StartPage, error) {
	return memoDoFor(ctx, s.memo, startPageKeep, "start|"+sc.json(), func(ctx context.Context) (StartPage, error) {
		return s.startPageScoped(ctx, sc)
	})
}

// startPageKeep is how long the front page numbers are kept (with the page memo on): the front page is
// the page that must always answer, also while large pages run, and 10 seconds of age do not matter there.
const startPageKeep = 10 * time.Second

// ListCVEPageStart is ListCVEPage for the front page card: the same answer, kept for startPageKeep.
func (s *Store) ListCVEPageStart(ctx context.Context, sc Scope, f CombinedFilter, spec CVESpec) (CVEGroupList, error) {
	return memoDoFor(ctx, s.memo, startPageKeep, fmt.Sprintf("startcard|%s|%+v|%+v", sc.json(), f, spec), func(ctx context.Context) (CVEGroupList, error) {
		return s.ListCVEPage(ctx, sc, f, spec)
	})
}

func (s *Store) startPageScoped(ctx context.Context, sc Scope) (StartPage, error) {
	rolls, err := s.rollups(ctx, sc)
	if err != nil {
		return StartPage{}, err
	}
	hosts, err := s.listHosts(ctx, sc, rolls)
	if err != nil {
		return StartPage{}, err
	}
	st, err := s.hostStatus(ctx, sc, rolls)
	if err != nil {
		return StartPage{}, err
	}
	setActNow(hosts, st)
	p := StartPage{Hosts: hosts}
	for _, h := range st {
		p.OpenProposals += h.OpenProposals
		p.AwaitingApproval += h.AwaitingApproval
		if h.RolloutFailed {
			p.RolloutFailed++
		}
	}
	return p, nil
}
