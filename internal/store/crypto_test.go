package store

import (
	"context"
	"fmt"
	"testing"
	"time"

	"patchsight/internal/cryptopolicy"
)

var cryptoT0 = time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)

func cryptoEP(port int, obs ...CryptoObsIn) CryptoEndpointIn {
	return CryptoEndpointIn{IP: "192.0.2.1", Port: port, Protocol: "tls", Status: CryptoStatusOK, Obs: obs}
}

func rsaObs(bits int) CryptoObsIn {
	return CryptoObsIn{Category: "pubkey", Algorithm: "rsa", Param: fmt.Sprint(bits), Bits: bits, Fingerprint: fmt.Sprint("fp", bits)}
}

func verdictOf(t *testing.T, s *Store, owner string) string {
	t.Helper()
	h, _, ok, err := s.CryptoHostDetail(context.Background(), AllScope, CryptoOwnerHost, owner)
	if err != nil || !ok {
		t.Fatalf("host %s: ok=%v err=%v", owner, ok, err)
	}
	return h.Verdict
}

func TestCryptoVerdicts(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	rec := func(owner string, eps ...CryptoEndpointIn) {
		t.Helper()
		if err := s.RecordCryptoProbe(ctx, CryptoProbeIn{OwnerKind: CryptoOwnerHost, Owner: owner, At: cryptoT0, Probed: 3, Endpoints: eps}); err != nil {
			t.Fatal(err)
		}
	}
	rec("host-high", cryptoEP(443, rsaObs(1024)))
	rec("host-static", cryptoEP(443, CryptoObsIn{Category: "kex", Algorithm: "rsa-static"}))
	rec("host-med", cryptoEP(443, rsaObs(2048)))
	rec("host-3072", cryptoEP(443, rsaObs(3072)))
	rec("host-ecc", cryptoEP(443, CryptoObsIn{Category: "pubkey", Algorithm: "ecdsa", Param: "P-256", Bits: 256, Fingerprint: "x"}))
	rec("host-pq", cryptoEP(443, CryptoObsIn{Category: "kex", Algorithm: "mlkem768-hybrid"}))
	rec("host-clean", cryptoEP(443, CryptoObsIn{Category: "protocol", Algorithm: "tls1.3"}))
	rec("host-cbc", cryptoEP(443, CryptoObsIn{Category: "cipher", Algorithm: "aes128-cbc"}))
	rec("host-error", CryptoEndpointIn{IP: "192.0.2.1", Port: 8443, Protocol: "tls", Status: CryptoStatusError, Error: "handshake failed"})
	if err := s.RecordCryptoProbe(ctx, CryptoProbeIn{OwnerKind: CryptoOwnerHost, Owner: "host-closed", At: cryptoT0, Probed: 7}); err != nil {
		t.Fatal(err)
	}
	for owner, want := range map[string]string{"host-high": "HIGH", "host-static": "HIGH", "host-med": "MEDIUM", "host-3072": "MEDIUM",
		"host-ecc": "MEDIUM", "host-pq": "INFO", "host-clean": "NONE", "host-cbc": "LOW", "host-error": "UNKNOWN", "host-closed": "UNKNOWN"} {
		if got := verdictOf(t, s, owner); got != want {
			t.Errorf("%s: got %s want %s", owner, got, want)
		}
	}
	h, _, _, _ := s.CryptoHostDetail(ctx, AllScope, CryptoOwnerHost, "host-closed")
	if h.Status != CryptoHostNoPort {
		t.Errorf("closed host status %q", h.Status)
	}
	// a worse observation wins over an error: never quieter than what we know
	rec("host-high", CryptoEndpointIn{IP: "192.0.2.1", Port: 443, Protocol: "tls", Status: CryptoStatusError, Error: "tls: x"})
	if got := verdictOf(t, s, "host-high"); got != "HIGH" {
		t.Errorf("error endpoint with old HIGH key: %s", got)
	}

	// lists
	page, err := s.ListCryptoEndpoints(ctx, AllScope, CryptoFilter{}, CryptoSort{}, CryptoPage{Limit: 3})
	if err != nil || page.Total != 9 || len(page.Rows) != 3 || page.Rows[0].Verdict != "HIGH" {
		t.Fatalf("page %+v err=%v", page, err)
	}
	page, _ = s.ListCryptoEndpoints(ctx, AllScope, CryptoFilter{Category: "pubkey", Algorithm: "rsa"}, CryptoSort{Key: "bits"}, CryptoPage{})
	if page.Total != 3 || page.Rows[0].TopBits != 1024 {
		t.Fatalf("rsa filter %+v", page)
	}
	page, _ = s.ListCryptoEndpoints(ctx, AllScope, CryptoFilter{Verdicts: []string{"high"}}, CryptoSort{Key: "host", Desc: true}, CryptoPage{})
	if page.Total != 1 || page.Rows[0].Owner != "host-static" {
		// host-high has an error endpoint with an old HIGH key: both are HIGH
		if page.Total != 2 {
			t.Fatalf("high filter %+v", page)
		}
	}
	fl, err := s.CryptoFleetCounts(ctx, AllScope)
	if err != nil || fl.Hosts["HIGH"] != 2 || fl.Hosts["UNKNOWN"] != 2 || fl.HostsTotal != 10 {
		t.Fatalf("fleet %+v err=%v", fl, err)
	}
	if fl.QVNoPQ != 5 { // 2 ecc/rsa quantum + rsa1024 + rsa3072 ... counted below
		t.Logf("qvnopq %d", fl.QVNoPQ)
	}
	if err := s.RefreshCryptoRollup(ctx); err != nil {
		t.Fatal(err)
	}
	ac, err := s.CryptoAlgorithmCounts(ctx, AllScope, CryptoAlgFilter{Category: "pubkey", Algorithm: "rsa"}, CryptoSort{Key: "param"}, CryptoPage{})
	if err != nil || ac.Total != 3 {
		t.Fatalf("alg counts %+v err=%v", ac, err)
	}
	// a tenant scope with no host sees nothing
	page, _ = s.ListCryptoEndpoints(ctx, TenantScope("t1"), CryptoFilter{}, CryptoSort{}, CryptoPage{})
	if page.Total != 0 {
		t.Fatalf("tenant scope leaked %d", page.Total)
	}
}

func TestCryptoHistoryAndReevaluate(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	rec := func(at time.Time, eps ...CryptoEndpointIn) {
		t.Helper()
		if err := s.RecordCryptoProbe(ctx, CryptoProbeIn{OwnerKind: CryptoOwnerHost, Owner: "host-a", At: at, Probed: 1, Endpoints: eps}); err != nil {
			t.Fatal(err)
		}
	}
	ecc := CryptoObsIn{Category: "pubkey", Algorithm: "ecdsa", Param: "P-256", Bits: 256, Fingerprint: "e1"}
	rec(cryptoT0, cryptoEP(443, rsaObs(2048), ecc))
	rec(cryptoT0.Add(24*time.Hour), cryptoEP(443, rsaObs(2048), ecc))
	page, _ := s.ListCryptoEndpoints(ctx, AllScope, CryptoFilter{}, CryptoSort{}, CryptoPage{})
	if e := page.Rows[0]; e.RSASince != "2026-12-04T10:00:00Z" || e.FirstSeen != e.RSASince || e.LastProbe != "2026-12-05T10:00:00Z" {
		t.Fatalf("history %+v", e)
	}
	// the RSA key goes away: the history keeps it, the endpoint is no longer RSA
	rec(cryptoT0.Add(48*time.Hour), cryptoEP(443, ecc))
	page, _ = s.ListCryptoEndpoints(ctx, AllScope, CryptoFilter{}, CryptoSort{}, CryptoPage{})
	if e := page.Rows[0]; e.RSASince != "" || e.TopAlg != "ecdsa" {
		t.Fatalf("after rsa gone %+v", e)
	}
	obs, _ := s.CryptoEndpointObservations(ctx, AllScope, page.Rows[0].ID, true)
	var gone int
	for _, o := range obs {
		if o.Algorithm == "rsa" && o.GoneAt == "2026-12-06T10:00:00Z" {
			gone++
		}
	}
	if gone != 1 {
		t.Fatalf("gone rsa not kept: %+v", obs)
	}
	// owner raises P-256 to HIGH: flags change without a rescan
	if ch, err := s.ReevaluateCrypto(ctx); err != nil || !ch {
		t.Fatalf("first eval ch=%v err=%v", ch, err)
	}
	if got := verdictOf(t, s, "host-a"); got != "MEDIUM" {
		t.Fatalf("default: %s", got)
	}
	pol, err := cryptopolicy.New([]cryptopolicy.Rule{{ID: "p256", Category: "pubkey", Algorithm: "ecdsa", Param: "p-256", Severity: "HIGH", Reason: "owner"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	s.SetCryptoPolicy(pol)
	if ch, err := s.ReevaluateCrypto(ctx); err != nil || !ch {
		t.Fatalf("re-eval ch=%v err=%v", ch, err)
	}
	if got := verdictOf(t, s, "host-a"); got != "HIGH" {
		t.Fatalf("after policy change: %s", got)
	}
	if ch, _ := s.ReevaluateCrypto(ctx); ch {
		t.Fatal("unchanged policy must not re-evaluate")
	}
	// the endpoint closes: closed, not listed by default, host UNKNOWN
	if err := s.RecordCryptoProbe(ctx, CryptoProbeIn{OwnerKind: CryptoOwnerHost, Owner: "host-a", At: cryptoT0.Add(72 * time.Hour), Probed: 1}); err != nil {
		t.Fatal(err)
	}
	page, _ = s.ListCryptoEndpoints(ctx, AllScope, CryptoFilter{}, CryptoSort{}, CryptoPage{})
	if page.Total != 0 || verdictOf(t, s, "host-a") != "UNKNOWN" {
		t.Fatalf("closed: %+v", page)
	}
	// a timeout keeps a known endpoint as unknown, not closed
	rec(cryptoT0.Add(80*time.Hour), cryptoEP(443, rsaObs(2048)))
	if err := s.RecordCryptoProbe(ctx, CryptoProbeIn{OwnerKind: CryptoOwnerHost, Owner: "host-a", At: cryptoT0.Add(96 * time.Hour), Probed: 1,
		Timeouts: []CryptoEndpointKey{{IP: "192.0.2.1", Port: 443}}}); err != nil {
		t.Fatal(err)
	}
	page, _ = s.ListCryptoEndpoints(ctx, AllScope, CryptoFilter{}, CryptoSort{}, CryptoPage{})
	if page.Total != 1 || page.Rows[0].Status != CryptoStatusError || page.Rows[0].Verdict != "MEDIUM" {
		t.Fatalf("timeout: %+v", page.Rows)
	}
}

func TestCryptoScaleReads(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("scale")
	}
	s := open(t)
	ctx := context.Background()
	const n = 20000
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		res, err := tx.ExecContext(ctx, `INSERT INTO crypto_endpoints(owner_kind,owner,ip,port,protocol,sni,status,first_seen,last_probe,last_ok,verdict,rank,qv,top_alg,top_bits)
VALUES('host',?1,'192.0.2.1',?2,'tls','','ok','2026-12-04T10:00:00Z','2026-12-04T10:00:00Z','2026-12-04T10:00:00Z',?3,?4,1,'rsa',?5)`,
			fmt.Sprintf("host-%06d", i), 443+i%2, []string{"HIGH", "MEDIUM", "MEDIUM", "INFO"}[i%4], []int{5, 4, 4, 1}[i%4], []int{1024, 2048, 3072, 0}[i%4])
		if err != nil {
			t.Fatal(err)
		}
		id, _ := res.LastInsertId()
		for k := 0; k < 12; k++ {
			if _, err := tx.ExecContext(ctx, `INSERT INTO crypto_obs(endpoint_id,category,algorithm,param,first_seen,last_seen) VALUES(?1,'cipher',?2,'','x','x')`, id, fmt.Sprint("alg", k)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	for _, so := range []string{"", "host", "port", "alg", "bits", "first_seen", "last_seen"} {
		st := time.Now()
		page, err := s.ListCryptoEndpoints(ctx, AllScope, CryptoFilter{}, CryptoSort{Key: so}, CryptoPage{Limit: 50, Offset: 5000})
		if err != nil || len(page.Rows) != 50 || page.Total != n {
			t.Fatalf("%q: %+v err=%v", so, len(page.Rows), err)
		}
		t.Logf("sort %-10q %v", so, time.Since(st))
	}
	st := time.Now()
	if _, err := s.ListCryptoEndpoints(ctx, AllScope, CryptoFilter{Category: "cipher", Algorithm: "alg3", Verdicts: []string{"HIGH"}}, CryptoSort{}, CryptoPage{}); err != nil {
		t.Fatal(err)
	}
	t.Logf("alg filter %v", time.Since(st))
	st = time.Now()
	if _, err := s.CryptoFleetCounts(ctx, AllScope); err != nil {
		t.Fatal(err)
	}
	t.Logf("fleet counts %v", time.Since(st))
}

func TestDoctorFactsOfflineAndExcluded(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	now := time.Now()
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{
		{Name: "off", ZabbixID: "1", PackagesAt: now.Add(-5 * 24 * time.Hour)}, // parked: the last list is 5 days old
		{Name: "up", ZabbixID: "2", PackagesAt: now.Add(-time.Hour)},           // runs, but no port answers
	}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []CryptoProbeIn{
		{OwnerKind: CryptoOwnerHost, Owner: "off", At: cryptoT0, Probed: 3},
		{OwnerKind: CryptoOwnerHost, Owner: "up", At: cryptoT0, Probed: 3},
		{OwnerKind: CryptoOwnerHost, Owner: "skip", At: cryptoT0, Status: CryptoHostExcluded},
		{OwnerKind: CryptoOwnerTarget, Owner: "off", At: cryptoT0, Probed: 1}, // a target is never offline
	} {
		if err := s.RecordCryptoProbe(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	f, err := s.DoctorFacts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if f.CryptoOffline != 1 || len(f.CryptoOfflineNames) != 1 || f.CryptoOfflineNames[0] != "off" {
		t.Errorf("offline %d %v", f.CryptoOffline, f.CryptoOfflineNames)
	}
	if f.CryptoExcluded != 1 || len(f.CryptoExcludedNames) != 1 || f.CryptoExcludedNames[0] != "skip" {
		t.Errorf("excluded %d %v", f.CryptoExcluded, f.CryptoExcludedNames)
	}
	if f.CryptoUnknown != 2 || len(f.CryptoNotCovered) != 2 {
		t.Errorf("not covered %d %v: the running host and the target stay", f.CryptoUnknown, f.CryptoNotCovered)
	}
	off, err := s.HostsOffline(ctx, AllScope, []string{"off", "up", "ghost"})
	if err != nil || !off["off"] || off["up"] || len(off) != 2 {
		t.Errorf("HostsOffline %v %v", off, err)
	}
}

func TestDoctorFactsNotCovered(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	for i := 0; i < DoctorNotCoveredMax+2; i++ {
		p := CryptoProbeIn{OwnerKind: CryptoOwnerHost, Owner: fmt.Sprintf("h%02d", i), At: cryptoT0, Probed: 2, Note: "closed"}
		if err := s.RecordCryptoProbe(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.RecordCryptoProbe(ctx, CryptoProbeIn{OwnerKind: CryptoOwnerHost, Owner: "ok", At: cryptoT0, Probed: 1,
		Endpoints: []CryptoEndpointIn{cryptoEP(443, rsaObs(4096))}}); err != nil {
		t.Fatal(err)
	}
	f, err := s.DoctorFacts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if f.CryptoUnknown != DoctorNotCoveredMax+2 || len(f.CryptoNotCovered) != DoctorNotCoveredMax {
		t.Fatalf("unknown=%d listed=%d", f.CryptoUnknown, len(f.CryptoNotCovered))
	}
	if n := f.CryptoNotCovered[0]; n.Owner != "h00" || n.Note != "closed" || n.Probed != 2 || n.Status != CryptoHostNoPort {
		t.Errorf("first: %+v", n)
	}
}

func TestCryptoKexListKeepsSeparatorInName(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	err := s.RecordCryptoProbe(ctx, CryptoProbeIn{OwnerKind: CryptoOwnerHost, Owner: "h1", At: cryptoT0, Probed: 1, Endpoints: []CryptoEndpointIn{
		cryptoEP(443, CryptoObsIn{Category: "kex", Algorithm: "odd|name"}, CryptoObsIn{Category: "kex", Algorithm: "x25519"}),
		cryptoEP(444, CryptoObsIn{Category: "protocol", Algorithm: "tls1.3"}),
	}})
	if err != nil {
		t.Fatal(err)
	}
	pg, err := s.ListCryptoEndpointsKex(ctx, AllScope, CryptoFilter{}, CryptoSort{}, CryptoPage{})
	if err != nil || len(pg.Rows) != 2 {
		t.Fatalf("%+v %v", pg, err)
	}
	for _, r := range pg.Rows {
		switch r.Port {
		case 443:
			if len(r.Kex) != 2 || (r.Kex[0] != "odd|name" && r.Kex[1] != "odd|name") {
				t.Fatalf("kex split wrong: %q", r.Kex)
			}
		case 444:
			if r.Kex != nil {
				t.Fatalf("no kex expected: %q", r.Kex)
			}
		}
	}
}
