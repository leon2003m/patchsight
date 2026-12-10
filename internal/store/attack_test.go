package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"reflect"
	"testing"
)

func TestAttackMigrationKeepsOldFindings(t *testing.T) {
	t.Parallel()
	path := oldSchema(t, "0016_refresh_state.sql")
	db, _ := sql.Open("sqlite", "file:"+path)
	for _, q := range []string{
		`INSERT INTO hosts(name,zabbix_id,updated_at) VALUES ('h1','1','x')`,
		`INSERT INTO findings(host,ecosystem,pkg,installed,path,vuln_id,severity,fixed_version,status,title,url,first_seen,last_seen)
		 VALUES ('h1','deb','bash','5','','CVE-1','HIGH','6','fixed','t','','a','b')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	_ = db.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatalf("upgrade from 0016: %v", err)
	}
	defer s.Close()
	l, err := s.ListFindingsFiltered(context.Background(), FindingFilter{}, 10)
	if err != nil || len(l.Findings) != 1 {
		t.Fatalf("%+v %v", l, err)
	}
	f := l.Findings[0]
	if f.AttackVector != Unknown || f.Impact != Unknown || f.PrivRequired != Unknown || f.UserInteraction != Unknown || f.RemoteUnauth {
		t.Errorf("old row not unknown: %+v", f)
	}
	if !hasTable(t, s, "host_ips") {
		t.Error("host_ips missing")
	}
	if l.UnknownVector != 1 || l.UnknownImpact != 1 {
		t.Errorf("unknown counts %+v", l)
	}
}

func attackFinding(id, sev, av, pr, impact string, remote bool) Finding {
	return Finding{Pkg: "pkg", Installed: "1", VulnID: id, Severity: sev, Status: "affected", Title: "title of " + id,
		AttackVector: av, PrivRequired: pr, UserInteraction: "none", Impact: impact, RemoteUnauth: remote}
}

func ids(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.VulnID)
	}
	return out
}

func TestListFindingsFiltered(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "a", ZabbixID: "1"}, {Name: "b", ZabbixID: "2"}}); err != nil {
		t.Fatal(err)
	}
	un := Finding{Pkg: "pkg", Installed: "1", VulnID: "CVE-UNK", Severity: "HIGH", Status: "affected", Title: "no data"} // defaults to unknown
	fs := []Finding{
		attackFinding("CVE-NET-RCE", "HIGH", "network", "none", ImpactCodeExec, true),
		attackFinding("CVE-NET-DOS", "HIGH", "network", "none", ImpactDoS, true),
		attackFinding("CVE-NET-LOGIN", "HIGH", "network", "low", ImpactCodeExec, false),
		attackFinding("CVE-LOC-PRIV", "HIGH", "local", "low", ImpactPrivesc, false),
		attackFinding("CVE-LOC-MEM", "HIGH", "local", "none", ImpactMemCorrupt, false),
		attackFinding("CVE-CRIT-LOC", "CRITICAL", "local", "low", ImpactOther, false),
		un,
	}
	fs[6].Title = "100% sure_thing"
	if err := s.SaveScan(ctx, "a", "h", "d", fs); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveScan(ctx, "b", "h", "d", []Finding{attackFinding("CVE-B", "LOW", "network", "none", ImpactInfoLeak, true)}); err != nil {
		t.Fatal(err)
	}
	list := func(f FindingFilter) FindingList {
		t.Helper()
		l, err := s.ListFindingsFiltered(ctx, f, 100)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	// Default view: severity first, then remote-unauth, then impact rank.
	all := list(FindingFilter{})
	want := []string{"CVE-CRIT-LOC", "CVE-NET-RCE", "CVE-NET-DOS", "CVE-NET-LOGIN", "CVE-LOC-PRIV", "CVE-LOC-MEM", "CVE-UNK", "CVE-B"}
	if all.Total != 8 || !reflect.DeepEqual(ids(all.Findings), want) {
		t.Errorf("order = %v (total %d)", ids(all.Findings), all.Total)
	}
	if all.UnknownVector != 1 || all.UnknownImpact != 1 {
		t.Errorf("unknown counts %+v", all)
	}
	// Vector filter: exact match, unknown included (not hidden).
	got := list(FindingFilter{Vector: "network"})
	if !reflect.DeepEqual(ids(got.Findings), []string{"CVE-NET-RCE", "CVE-NET-DOS", "CVE-NET-LOGIN", "CVE-UNK", "CVE-B"}) {
		t.Errorf("vector network: %v", ids(got.Findings))
	}
	if got.UnknownVector != 1 {
		t.Errorf("unknown included count %d", got.UnknownVector)
	}
	// Intended: local lists exact matches only (no unknowns).
	got = list(FindingFilter{Vector: "local"})
	if !reflect.DeepEqual(ids(got.Findings), []string{"CVE-CRIT-LOC", "CVE-LOC-PRIV", "CVE-LOC-MEM"}) || got.UnknownVector != 0 {
		t.Errorf("vector local: %v unknown %d", ids(got.Findings), got.UnknownVector)
	}
	got = list(FindingFilter{Vector: "network"})
	// ... and hidden only when asked.
	got = list(FindingFilter{Vector: "network", HideUnknown: true})
	if !reflect.DeepEqual(ids(got.Findings), []string{"CVE-NET-RCE", "CVE-NET-DOS", "CVE-NET-LOGIN", "CVE-B"}) {
		t.Errorf("hide unknown: %v", ids(got.Findings))
	}
	// Hide unknown without a dimension filter changes nothing.
	if got = list(FindingFilter{HideUnknown: true}); got.Total != 8 {
		t.Errorf("hide without filter: %d", got.Total)
	}
	got = list(FindingFilter{Impact: ImpactCodeExec})
	if !reflect.DeepEqual(ids(got.Findings), []string{"CVE-NET-RCE", "CVE-NET-LOGIN", "CVE-UNK"}) {
		t.Errorf("impact: %v", ids(got.Findings))
	}
	got = list(FindingFilter{RemoteUnauth: true})
	if !reflect.DeepEqual(ids(got.Findings), []string{"CVE-NET-RCE", "CVE-NET-DOS", "CVE-UNK", "CVE-B"}) {
		t.Errorf("remote: %v", ids(got.Findings))
	}
	got = list(FindingFilter{RemoteUnauth: true, HideUnknown: true})
	if !reflect.DeepEqual(ids(got.Findings), []string{"CVE-NET-RCE", "CVE-NET-DOS", "CVE-B"}) {
		t.Errorf("remote hide: %v", ids(got.Findings))
	}
	got = list(FindingFilter{Vector: "network", Impact: ImpactCodeExec, Host: "a", Severity: "HIGH"})
	if !reflect.DeepEqual(ids(got.Findings), []string{"CVE-NET-RCE", "CVE-NET-LOGIN", "CVE-UNK"}) {
		t.Errorf("combined: %v", ids(got.Findings))
	}
	// Search: wildcards in the query are literal.
	for q, want := range map[string][]string{
		"net-dos":                    {"CVE-NET-DOS"}, // case-insensitive, id
		"title of CVE-LOC-P":         {"CVE-LOC-PRIV"},
		"100%":                       {"CVE-UNK"},
		"sure_thing":                 {"CVE-UNK"},
		"%":                          {"CVE-UNK"}, // only the one title with a literal %
		"_":                          {"CVE-UNK"},
		"100_":                       nil, // '_' is not "any character"
		"sure%thing":                 nil,
		`\`:                          nil,
		"'; DROP TABLE findings; --": nil,
	} {
		g := list(FindingFilter{Query: q})
		if !reflect.DeepEqual(ids(g.Findings), want) {
			t.Errorf("query %q: %v want %v", q, ids(g.Findings), want)
		}
	}
	if list(FindingFilter{Query: "pkg", Host: "b"}).Total != 1 {
		t.Error("package search")
	}
	// Host list (subnet filter): nil = all, empty = none.
	if n := list(FindingFilter{Hosts: []string{}}).Total; n != 0 {
		t.Errorf("empty host list matched %d", n)
	}
	if n := list(FindingFilter{Hosts: []string{"b"}}).Total; n != 1 {
		t.Errorf("host list b: %d", n)
	}
	if n := list(FindingFilter{Hosts: []string{`a"]--`}}).Total; n != 0 {
		t.Errorf("odd host name: %d", n)
	}
	// The stored derived fields round trip.
	for _, f := range all.Findings {
		if f.VulnID == "CVE-NET-RCE" && (!f.RemoteUnauth || f.PrivRequired != "none" || f.UserInteraction != "none") {
			t.Errorf("round trip: %+v", f)
		}
	}
}

func TestHostIPsStored(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{
		{Name: "a", ZabbixID: "1", IPs: []string{"10.0.0.10", "10.0.0.9", "2001:db8::1", "10.0.0.9"}},
		{Name: "b", ZabbixID: "2"},
	}); err != nil {
		t.Fatal(err)
	}
	hs, err := s.ListHosts(ctx)
	if err != nil || len(hs) != 2 {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(hs[0].IPs, []string{"10.0.0.9", "10.0.0.10", "2001:db8::1"}) || len(hs[1].IPs) != 0 {
		t.Errorf("ips: %v / %v", hs[0].IPs, hs[1].IPs)
	}
	// A new snapshot replaces them.
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "a", ZabbixID: "1", IPs: []string{"192.168.1.1"}}}); err != nil {
		t.Fatal(err)
	}
	if hs, _ = s.ListHosts(ctx); !reflect.DeepEqual(hs[0].IPs, []string{"192.168.1.1"}) {
		t.Errorf("after replace: %v", hs[0].IPs)
	}
}

// Proposal targets carry the derived fields, but the target hash (and with it
// the proposal identity) depends only on the CVE/package/version identity.
func TestProposalTargetsCarryAttackFieldsHashStable(t *testing.T) {
	t.Parallel()
	a := []ProposalTarget{{VulnID: "CVE-1", Pkg: "p", Installed: "1", FixedVersion: "2"}}
	b := []ProposalTarget{{VulnID: "CVE-1", Pkg: "p", Installed: "1", FixedVersion: "2", Severity: "HIGH", Title: "t",
		AttackVector: "network", PrivRequired: "none", UserInteraction: "none", Impact: ImpactCodeExec, RemoteUnauth: true}}
	if targetHash(a) != targetHash(b) {
		t.Error("target hash depends on display fields")
	}
	j, _ := json.Marshal(a[0])
	if string(j) != `{"vuln_id":"CVE-1","pkg":"p","installed":"1","fixed_version":"2","severity":"","title":"","url":""}` {
		t.Errorf("omitempty: %s", j)
	}

	s := open(t)
	ctx := context.Background()
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "a", ZabbixID: "1"}}); err != nil {
		t.Fatal(err)
	}
	f := Finding{Pkg: "p", Installed: "1", VulnID: "CVE-1", Severity: "HIGH", FixedVersion: "2", Status: "fixed"}
	if err := s.SaveScan(ctx, "a", "h", "d", []Finding{f}); err != nil {
		t.Fatal(err)
	}
	if err := s.SyncProposals(ctx, "a", ""); err != nil {
		t.Fatal(err)
	}
	ps, err := s.ListProposals(ctx, 10)
	if err != nil || len(ps) != 1 {
		t.Fatalf("%v %v", ps, err)
	}
	first := ps[0]
	if first.Targets[0].AttackVector != Unknown {
		t.Errorf("targets: %+v", first.Targets)
	}
	// The next scan knows more about the same CVE: the open proposal gets the
	// new fields, keeps its hash and identity, and gets no new history event.
	f.AttackVector, f.PrivRequired, f.UserInteraction, f.Impact, f.RemoteUnauth = "network", "none", "none", ImpactCodeExec, true
	if err := s.SaveScan(ctx, "a", "h2", "d", []Finding{f}); err != nil {
		t.Fatal(err)
	}
	if err := s.SyncProposals(ctx, "a", ""); err != nil {
		t.Fatal(err)
	}
	p, events, ok, err := s.GetProposal(ctx, first.ID)
	if err != nil || !ok {
		t.Fatal(err)
	}
	if p.TargetHash != first.TargetHash {
		t.Error("target hash changed")
	}
	if t0 := p.Targets[0]; t0.AttackVector != "network" || !t0.RemoteUnauth || t0.Impact != ImpactCodeExec {
		t.Errorf("targets not refreshed: %+v", t0)
	}
	if n, _ := s.ListProposals(ctx, 10); len(n) != 1 {
		t.Errorf("%d proposals", len(n))
	}
	if len(events) != 1 {
		t.Errorf("events: %v", events)
	}
}
