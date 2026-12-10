package web

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"patchsight/internal/exploit"
	"patchsight/internal/proprank"
)

type rankedProposal struct {
	ID         int64  `json:"id"`
	Rank       int    `json:"rank"`
	RankReason string `json:"rank_reason"`
	RankKeys   struct {
		WorstTier     string `json:"worst_tier"`
		TierTargets   int    `json:"tier_targets"`
		WorstSeverity string `json:"worst_severity"`
		FixClear      bool   `json:"fix_clear"`
		Disruption    string `json:"disruption"`
		CVECount      int    `json:"cve_count"`
		KEV           bool   `json:"kev"`
		KEVTargets    int    `json:"kev_targets"`
		Exposure      string `json:"exposure"`
		KEVFeed       string `json:"kev_feed"`
	} `json:"rank_keys"`
}

// mcpStructured decodes the structuredContent of a tools/call answer (plain
// JSON or one SSE data line).
func mcpStructured(t *testing.T, body string, out any) {
	t.Helper()
	raw := strings.TrimSpace(body)
	for _, l := range strings.Split(body, "\n") {
		if strings.HasPrefix(l, "data: ") {
			raw = strings.TrimPrefix(l, "data: ")
		}
	}
	var rpc struct {
		Result struct {
			Structured json.RawMessage `json:"structuredContent"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(raw), &rpc); err != nil || len(rpc.Result.Structured) == 0 {
		t.Fatalf("mcp answer: %v: %.300s", err, body)
	}
	if err := json.Unmarshal(rpc.Result.Structured, out); err != nil {
		t.Fatal(err)
	}
}

// The /proposals page, MCP list_proposals and MCP get_proposal show the same
// order, and rank_reason / rank_keys carry the real key values. In the leak
// fixture the non-tenant-a hosts have an extra CRITICAL CVE, so they rank
// before tenant a's single HIGH one although they are not older.
func TestProposalsPageAndMCPShareRankOrder(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	linkRe := regexp.MustCompile(`href="/proposals/(\d+)"`)
	cases := []struct {
		name      string
		h         http.Header
		wantCount int
	}{{"global", uGViewer, len(leakHosts)}, {"tenant a", uAViewer, 2}}
	for _, c := range cases {
		w := do(e.env, "GET", "/proposals", c.h, nil)
		var page []int64
		for _, m := range linkRe.FindAllStringSubmatch(w.Body.String(), -1) {
			id, _ := strconv.ParseInt(m[1], 10, 64)
			page = append(page, id)
		}
		st, body := e.mcpCall(t, c.h, "list_proposals", map[string]any{})
		if st != 200 {
			t.Fatalf("%s: mcp %d", c.name, st)
		}
		var list struct {
			Proposals []rankedProposal `json:"proposals"`
		}
		mcpStructured(t, body, &list)
		ps := list.Proposals
		if len(ps) != c.wantCount || len(page) != len(ps) {
			t.Fatalf("%s: page %v, mcp %d proposals (want %d)", c.name, page, len(ps), c.wantCount)
		}
		for i, p := range ps {
			if p.ID != page[i] || p.Rank != i+1 {
				t.Errorf("%s: position %d: mcp id %d rank %d, page id %d", c.name, i, p.ID, p.Rank, page[i])
			}
			k := p.RankKeys
			if !strings.HasPrefix(p.RankReason, "rank "+strconv.Itoa(i+1)+" of "+strconv.Itoa(len(ps))+": ") || k.WorstTier == "" ||
				!strings.Contains(p.RankReason, "tier "+k.WorstTier) || !strings.Contains(p.RankReason, "worst "+k.WorstSeverity) ||
				!strings.Contains(p.RankReason, strconv.Itoa(k.CVECount)+" CVE") || k.Disruption != "restart_services" || !k.FixClear {
				t.Errorf("%s: row %d reason/keys: %s %+v", c.name, i, p.RankReason, k)
			}
			gst, gbody := e.mcpCall(t, c.h, "get_proposal", map[string]any{"id": p.ID})
			var got rankedProposal
			mcpStructured(t, gbody, &got)
			if gst != 200 || got.Rank != i+1 || got.RankReason != p.RankReason {
				t.Errorf("%s: get_proposal %d: rank %d, reason %q; list says %d %q", c.name, p.ID, got.Rank, got.RankReason, i+1, p.RankReason)
			}
		}
		first, last := ps[0].RankKeys, ps[len(ps)-1].RankKeys
		if c.name == "global" && (first.WorstSeverity != "CRITICAL" || first.CVECount != 2 || last.WorstSeverity != "HIGH" || last.CVECount != 1) {
			t.Errorf("global order: first %+v last %+v", first, last)
		}
		if c.name == "tenant a" && (first.WorstSeverity != "HIGH" || first.CVECount != 1) {
			t.Errorf("tenant a keys: %+v", first)
		}
	}
}

// fixedSource is a proprank.Source with fixed data (the real one is internal/exploit).
type fixedSource struct{ sig proprank.Signals }

func (f fixedSource) Signals(context.Context, []string, []string) (proprank.Signals, error) {
	return f.sig, nil
}

// With KEV and exposure data the page and both MCP tools still show one order,
// the new keys decide it, and a tenant sees only values for its own hosts.
func TestProposalsPageAndMCPShareRankOrderWithStage2Data(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	e.srv.rank = fixedSource{proprank.Signals{
		KEVState: proprank.FeedOK, KEVDate: "2026-11-11", KEV: map[string]bool{"CVE-2026-2000": true},
		EPSSState: proprank.FeedOff, ExposureOn: true, ExposureGenerated: "2026-11-12T10:00:00Z",
		Exposure: map[string]string{"alpha-db": "internet", "bravo-db": "internet", "bravo-web": "lan"},
	}}
	e.srv.rankStatus = func(context.Context) (exploit.Status, error) {
		return exploit.Status{Feeds: []exploit.FeedStatus{{Name: "kev", Enabled: true, State: "ok", LastOK: "x", DataDate: "2026-11-11"}, {Name: "epss"}},
			Exposure: exploit.ExposureStatus{Enabled: true, Loaded: true, Generated: time.Date(2026, 11, 12, 10, 0, 0, 0, time.UTC)}}, nil
	}
	linkRe := regexp.MustCompile(`href="/proposals/(\d+)"`)
	for _, c := range []struct {
		name string
		h    http.Header
		n    int
	}{{"global", uGViewer, len(leakHosts)}, {"tenant a", uAViewer, 2}} {
		w := do(e.env, "GET", "/proposals", c.h, nil)
		var page []int64
		for _, m := range linkRe.FindAllStringSubmatch(w.Body.String(), -1) {
			id, _ := strconv.ParseInt(m[1], 10, 64)
			page = append(page, id)
		}
		if !strings.Contains(w.Body.String(), "Ranking data: KEV ok (data of 2026-11-11); EPSS feed off; exposure file of 2026-11-12.") {
			t.Errorf("%s: no ranking note: %.400s", c.name, w.Body.String())
		}
		st, body := e.mcpCall(t, c.h, "list_proposals", map[string]any{})
		var list struct {
			Proposals []rankedProposal `json:"proposals"`
		}
		mcpStructured(t, body, &list)
		ps := list.Proposals
		if st != 200 || len(ps) != c.n || len(page) != len(ps) {
			t.Fatalf("%s: status %d, %d proposals, page %v", c.name, st, len(ps), page)
		}
		for i, p := range ps {
			if p.ID != page[i] {
				t.Errorf("%s: position %d: mcp %d page %d", c.name, i, p.ID, page[i])
			}
			gst, gbody := e.mcpCall(t, c.h, "get_proposal", map[string]any{"id": p.ID})
			var got rankedProposal
			mcpStructured(t, gbody, &got)
			if gst != 200 || got.Rank != i+1 || got.RankReason != p.RankReason || got.RankKeys.Exposure != p.RankKeys.Exposure {
				t.Errorf("%s: get_proposal %d disagrees with the list", c.name, p.ID)
			}
			if p.RankKeys.KEVFeed != "ok" || !strings.Contains(p.RankReason, "exposure "+p.RankKeys.Exposure) {
				t.Errorf("%s: %s %+v", c.name, p.RankReason, p.RankKeys)
			}
		}
		first := ps[0]
		switch c.name {
		case "global": // KEV (every non-a host), then exposure internet: bravo-db
			if !first.RankKeys.KEV || first.RankKeys.KEVTargets != 1 || first.RankKeys.Exposure != "internet" || !strings.Contains(first.RankReason, "KEV listed (1 target)") ||
				ps[len(ps)-1].RankKeys.KEV {
				t.Errorf("global: first %s %+v", first.RankReason, first.RankKeys)
			}
		case "tenant a": // no KEV; alpha-db is internet-exposed and so first although alpha-web is older
			if first.RankKeys.KEV || first.RankKeys.Exposure != "internet" || ps[1].RankKeys.Exposure != "unknown" ||
				!strings.Contains(ps[1].RankReason, "exposure unknown (ranked as dmz)") || !strings.Contains(first.RankReason, "not in KEV") {
				t.Errorf("tenant a: %s | %s", first.RankReason, ps[1].RankReason)
			}
			if strings.Contains(body+w.Body.String(), "bravo") {
				t.Error("tenant a sees the other tenant")
			}
		}
	}
}
