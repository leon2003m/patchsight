package proprank

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"patchsight/internal/fixplan"
	"patchsight/internal/store"
)

func f64(v float64) *float64 { return &v }

func TestItemChips(t *testing.T) {
	open := store.Proposal{State: store.StateOpen}
	full := &Keys{KEV: true, KEVTargets: 2, Exposure: "internet", MaxEPSS: f64(0.94), epss: 94, WorstTier: "now", TierTargets: 3,
		RemoteUnauthTargets: 1, WorstSeverity: "CRITICAL", FixClear: true, Disruption: "reboot", KEVFeed: FeedOK}
	for _, c := range []struct {
		name string
		it   Item
		want []string
	}{
		{"pending", Item{Proposal: open, Pending: true}, []string{"Ranking pending: the background ranking has not computed this rank yet"}},
		{"open outside bound", Item{Proposal: open}, []string{"Not ranked: outside the ranked bound"}},
		{"not open", Item{Proposal: store.Proposal{State: store.StateFailed}}, []string{"Not ranked: only open proposals are ranked"}},
		{"everything", Item{Proposal: open, Rank: 2, OpenTotal: 9, Keys: full}, []string{
			"Rank 2 of 9", "Known exploited (KEV)", "Exposure: internet", "EPSS 0.94", "Tier now (3 targets)",
			"1 target remote without login", "Worst severity CRITICAL", "Reboot needed"}},
		{"nothing known", Item{Proposal: open, Rank: 1, OpenTotal: 1, Keys: &Keys{KEVFeed: FeedOff, Exposure: ExpUnknown, WorstSeverity: "LOW", Disruption: "none"}}, []string{
			"Rank 1 of 1", "KEV data not available", "Exposure unknown (treated as dmz)", "Worst severity LOW", "Fixed versions unclear: check by hand", "No reboot needed"}},
		{"kev unavailable, services", Item{Proposal: open, Rank: 1, OpenTotal: 1, Keys: &Keys{KEVFeed: FeedUnavailable, Exposure: "lan", WorstSeverity: "HIGH", FixClear: true, Disruption: "restart_services", ContainerKernel: 1}}, []string{
			"Rank 1 of 1", "KEV data not available", "Exposure: lan", "Worst severity HIGH", "Service restart needed", "Container: kernel packages have no effect here"}},
		{"kev ok, not listed: no kev chip", Item{Proposal: open, Rank: 1, OpenTotal: 1, Keys: &Keys{KEVFeed: FeedOK, Exposure: "lan", WorstSeverity: "HIGH", FixClear: true}}, []string{
			"Rank 1 of 1", "Exposure: lan", "Worst severity HIGH"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := c.it.Chips(); !slices.Equal(got, c.want) {
				t.Errorf("got  %q\nwant %q", got, c.want)
			}
		})
	}
}

func TestReasonTextsForFeedStates(t *testing.T) {
	base := func(k Keys) string {
		k.WorstSeverity, k.Disruption, k.CreatedAt = "HIGH", "none", "2026-11-10T08:00:00Z"
		return Item{Proposal: store.Proposal{State: store.StateOpen}, Rank: 1, OpenTotal: 1, Keys: &k}.Reason()
	}
	for _, c := range []struct {
		name string
		k    Keys
		want []string
	}{
		{"feeds off", Keys{KEVFeed: FeedOff, EPSSFeed: FeedOff, Exposure: ExpUnknown, ExposureSource: "off"},
			[]string{"KEV feed off", "EPSS feed off", "exposure unknown (exposure file off, ranked as dmz)", "no tier"}},
		{"no data", Keys{KEVFeed: FeedUnavailable, EPSSFeed: FeedOK, Exposure: ExpUnknown, ExposureSource: "file"},
			[]string{"KEV feed has no data", "no EPSS data", "exposure unknown (ranked as dmz)"}},
		{"stale", Keys{KEV: true, KEVTargets: 1, KEVFeed: FeedStale, MaxEPSS: f64(0.5), epss: 50, EPSSFeed: FeedStale, Exposure: "dmz"},
			[]string{"KEV listed (1 target) [data stale]", "EPSS 0.50 [data stale]", "exposure dmz"}},
		{"not in kev", Keys{KEVFeed: FeedStale, Exposure: "lan"}, []string{"not in KEV [data stale]"}},
		{"container only", Keys{KEVFeed: FeedOff, Exposure: "lan", ContainerKernel: 2, ContainerType: "lxc"},
			[]string{"host is a container (lxc): 2 targets of kernel packages", "ranks last"}},
		{"container with tier", Keys{KEVFeed: FeedOff, Exposure: "lan", ContainerKernel: 1, ContainerType: "lxc", WorstTier: "now"},
			[]string{"1 target of kernel packages"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := base(c.k)
			for _, m := range c.want {
				if !strings.Contains(r, m) {
					t.Errorf("lacks %q: %s", m, r)
				}
			}
			if c.name == "container with tier" && strings.Contains(r, "ranks last") {
				t.Errorf("a container host with other targets does not rank last: %s", r)
			}
		})
	}
	// open proposal without keys and not pending: outside the bound
	r := Item{Proposal: store.Proposal{State: store.StateOpen}}.Reason()
	if !strings.Contains(r, "outside the ranked bound") {
		t.Errorf("%s", r)
	}
	r = Item{Proposal: store.Proposal{State: store.StateOpen}, Pending: true}.Reason()
	if !strings.Contains(r, "ranking pending") {
		t.Errorf("%s", r)
	}
}

func TestTargetEPSSAndKEVAreCaseInsensitive(t *testing.T) {
	s := Signals{KEV: map[string]bool{"CVE-2026-1": true}, EPSS: map[string]float64{"CVE-2026-1": 0}}
	tg := store.ProposalTarget{VulnID: "cve-2026-1"}
	if !s.TargetKEV(tg) {
		t.Error("lower-case id must match the upper-case catalog")
	}
	if e := s.TargetEPSS(tg); e == nil || *e != 0 {
		t.Errorf("a stored 0 score is data, not 'no data': %v", e)
	}
	if e := s.TargetEPSS(store.ProposalTarget{VulnID: "CVE-2026-2"}); e != nil {
		t.Errorf("unknown CVE: %v", *e)
	}
	if (Signals{}).TargetKEV(tg) || (Signals{}).TargetEPSS(tg) != nil {
		t.Error("zero Signals knows nothing")
	}
}

func TestProposalSignalsNilSource(t *testing.T) {
	sig, err := ProposalSignals(context.Background(), nil, prop(1, "2026-11-10T08:00:00Z", nowT("CVE-1", "a", "HIGH")))
	if err != nil {
		t.Fatal(err)
	}
	if sig.KEVState != "" || sig.EPSSState != "" || len(sig.KEV) != 0 {
		t.Errorf("%+v", sig)
	}
	if _, err := ProposalSignals(context.Background(), errSource{}, prop(1, "2026-11-10T08:00:00Z", nowT("CVE-1", "a", "HIGH"))); err == nil {
		t.Error("source error must surface")
	}
}

func TestKeysOfRank(t *testing.T) {
	if KeysOfRank(nil) != nil {
		t.Error("nil rank")
	}
	if KeysOfRank(&store.ProposalRank{KeysJSON: "not json"}) != nil {
		t.Error("unreadable JSON must give nil, not a zero Keys")
	}
	if KeysOfRank(&store.ProposalRank{KeysJSON: ""}) != nil {
		t.Error("empty JSON")
	}
	b, _ := json.Marshal(Keys{WorstTier: "now", Exposure: "lan"})
	k := KeysOfRank(&store.ProposalRank{KeysJSON: string(b), Bucket: 3, Disruption: 2, Exposure: 1, EPSS: 77})
	if k == nil || k.WorstTier != "now" || k.bucket != 3 || k.disruption != 2 || k.exposure != 1 || k.epss != 77 {
		t.Errorf("%+v", k)
	}
}

func TestRowItemAndPending(t *testing.T) {
	open := store.Proposal{ID: 4, State: store.StateOpen}
	if !(Row{RankedProposal: store.RankedProposal{Proposal: open}}).Pending() {
		t.Error("open row without keys is pending")
	}
	if (Row{RankedProposal: store.RankedProposal{Proposal: open}, Keys: &Keys{}}).Pending() {
		t.Error("open row with keys is ranked")
	}
	if (Row{RankedProposal: store.RankedProposal{Proposal: store.Proposal{State: store.StateFailed}}}).Pending() {
		t.Error("a closed proposal is never pending")
	}
	it := Row{RankedProposal: store.RankedProposal{Proposal: open, Position: 3, OpenTotal: 8}}.Item()
	if it.ID != 4 || it.Rank != 3 || it.OpenTotal != 8 || !it.Pending || it.Keys != nil {
		t.Errorf("%+v", it)
	}
}

// listerOnly has neither HostApts nor HostVirtContainers.
type listerOnly struct{}

type errApt struct{ aptLister }

func (errApt) HostApts(context.Context, []string) (map[string]*store.HostApt, error) {
	return nil, errors.New("boom")
}

type errContainer struct{ containerLister }

func (errContainer) HostVirtContainers(context.Context, []string) (map[string]string, error) {
	return nil, errors.New("boom")
}

func TestFixDataOf(t *testing.T) {
	ctx := context.Background()
	ps := []store.Proposal{{Host: "b"}, {Host: "a"}, {Host: "b"}}
	if FixDataOf(ctx, listerOnly{}, ps) != nil {
		t.Error("a store without the lookups gives nil")
	}
	if FixDataOf(ctx, aptLister{}, nil) != nil {
		t.Error("no proposals gives nil")
	}
	d := FixDataOf(ctx, aptLister{apts: map[string]*store.HostApt{"a": {Candidates: map[string]string{"x": "2"}}}}, ps)
	if len(d) != 2 || d["a"].Apt == nil || d["b"].Apt == nil || d["a"].Apt.Candidates["x"] != "2" {
		t.Errorf("%+v", d)
	}
	if FixDataOf(ctx, errApt{}, ps) != nil {
		t.Error("a lookup error gives nil: the plain text is the fallback")
	}
	if FixDataOf(ctx, errContainer{}, ps) != nil {
		t.Error("a container lookup error gives nil")
	}
	cd := FixDataOf(ctx, containerLister{}, ps)
	if len(cd) != 2 {
		t.Errorf("%+v", cd)
	}
}

func TestFixDataSummaryFallsBackToPlainText(t *testing.T) {
	p := prop(1, "2026-11-10T08:00:00Z", fixT("CVE-1", "curl", "1.0", "1.1"))
	p.Host = "unknown-host"
	if got, want := (FixData{}).Summary(p), fixplan.Summary(p.Targets); got != want {
		t.Errorf("%q want %q", got, want)
	}
	var nilData FixData
	if got, want := nilData.Summary(p), fixplan.Summary(p.Targets); got != want {
		t.Errorf("%q want %q", got, want)
	}
}

// stateStore is a RankStore that only answers RankState and counts the calls.
type stateStore struct {
	RankStore
	st    store.RankState
	err   error
	calls atomic.Int32
}

func (s *stateStore) RankState(context.Context) (store.RankState, error) {
	s.calls.Add(1)
	return s.st, s.err
}

func TestStatusOf(t *testing.T) {
	ctx := context.Background()
	at := time.Date(2026, 11, 10, 8, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name         string
		st           store.RankState
		wantOutdated bool
	}{
		{"never ranked", store.RankState{}, true},
		{"epoch matches", store.RankState{FP: "abc|5", Epoch: 5, RankedAt: at}, false},
		{"epoch moved", store.RankState{FP: "abc|4", Epoch: 5, RankedAt: at}, true},
		{"no separator in fingerprint", store.RankState{FP: "abc", Epoch: 5, RankedAt: at}, true},
		{"epoch 0 and empty fingerprint", store.RankState{RankedAt: at}, true}, // "" != "0"
		{"last separator wins", store.RankState{FP: "a|b|7", Epoch: 7, RankedAt: at}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := StatusOf(ctx, &stateStore{st: c.st})
			if err != nil {
				t.Fatal(err)
			}
			if got.Outdated != c.wantOutdated || !got.RankedAt.Equal(c.st.RankedAt) || got.Running {
				t.Errorf("%+v", got)
			}
		})
	}
	if _, err := StatusOf(ctx, &stateStore{err: errors.New("db")}); err == nil {
		t.Error("store error must surface")
	}
	runningSince.Store(at.UnixNano())
	defer runningSince.Store(0)
	got, _ := StatusOf(ctx, &stateStore{st: store.RankState{FP: "x|1", Epoch: 1, RankedAt: at}})
	if !got.Running || !got.Since.Equal(at) {
		t.Errorf("running state lost: %+v", got)
	}
}

func TestKickNeverBlocks(t *testing.T) {
	var nilR *Refresher
	nilR.Kick() // must not panic
	r := &Refresher{}
	done := make(chan struct{})
	go func() {
		for i := 0; i < 10; i++ { // the channel holds one kick; the rest are dropped
			r.Kick()
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Kick blocked")
	}
	if len(r.kickCh()) != 1 {
		t.Errorf("queued kicks = %d, want 1", len(r.kickCh()))
	}
}

// The refresher runs once at start, again on a kick (after Settle), and stops with the context.
func TestRefresherRunKickAndStop(t *testing.T) {
	ss := &stateStore{err: errors.New("db down")} // Ensure fails at the first read: counts the runs
	r := &Refresher{Store: ss, Every: time.Hour, Settle: time.Millisecond, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	wait := func(n int32) {
		t.Helper()
		deadline := time.After(5 * time.Second)
		for ss.calls.Load() < n {
			select {
			case <-deadline:
				t.Fatalf("only %d runs, want %d", ss.calls.Load(), n)
			case <-time.After(2 * time.Millisecond):
			}
		}
	}
	wait(1)
	r.Kick()
	wait(2)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}
}
