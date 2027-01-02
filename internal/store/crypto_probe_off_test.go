package store

import (
	"context"
	"testing"
	"time"
)

// With the network probe off, its old results must not stay current: never clean, old flags kept, and a
// host's own report replaces them.
func TestExpireCryptoNetworkData(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	rec := func(p CryptoProbeIn) {
		t.Helper()
		if p.OwnerKind == "" {
			p.OwnerKind = CryptoOwnerHost
		}
		p.Probed = 1
		if err := s.RecordCryptoProbe(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	good := cryptoEP(443, CryptoObsIn{Category: "protocol", Algorithm: "tls1.3"})
	bad := cryptoEP(443, rsaObs(1024))
	rec(CryptoProbeIn{Owner: "clean", At: cryptoT0, Endpoints: []CryptoEndpointIn{good}})
	rec(CryptoProbeIn{Owner: "high", At: cryptoT0, Endpoints: []CryptoEndpointIn{bad}})
	rec(CryptoProbeIn{OwnerKind: CryptoOwnerAsset, Owner: "sw1", At: cryptoT0, Endpoints: []CryptoEndpointIn{good}})
	rec(CryptoProbeIn{OwnerKind: CryptoOwnerAsset, Owner: "gone", At: cryptoT0, Endpoints: []CryptoEndpointIn{good}})
	rec(CryptoProbeIn{OwnerKind: CryptoOwnerTarget, Owner: "t1", At: cryptoT0, Endpoints: []CryptoEndpointIn{good}})
	// "own" has probe data and then a report of its own (another port).
	agent := cryptoEP(22, CryptoObsIn{Category: "protocol", Algorithm: "tls1.3"})
	rec(CryptoProbeIn{Owner: "own", At: cryptoT0, Endpoints: []CryptoEndpointIn{bad}})
	rec(CryptoProbeIn{Source: CryptoSourceAgent, Owner: "own", At: cryptoT0, Endpoints: []CryptoEndpointIn{agent}})

	check := func(owner, kind, verdict, status string, live int) {
		t.Helper()
		h, eps, ok, err := s.CryptoHostDetail(ctx, AllScope, kind, owner)
		if err != nil || !ok {
			t.Fatalf("%s: %v %v", owner, ok, err)
		}
		n := 0
		for _, e := range eps {
			if e.Status != CryptoStatusClosed {
				n++
			}
		}
		if h.Verdict != verdict || h.Status != status || n != live {
			t.Errorf("%s: verdict %s status %s live %d, want %s %s %d", owner, h.Verdict, h.Status, n, verdict, status, live)
		}
	}
	for range 2 { // idempotent
		if err := s.ExpireCryptoNetworkData(ctx, map[string]bool{"sw1": true}, cryptoT0.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		check("clean", CryptoOwnerHost, "UNKNOWN", CryptoHostNoAgent, 1)
		check("high", CryptoOwnerHost, "HIGH", CryptoHostNoAgent, 1)
		check("sw1", CryptoOwnerAsset, "UNKNOWN", CryptoHostProbeOff, 1)
		check("own", CryptoOwnerHost, "NONE", CryptoStatusOK, 1)
		for kind, owner := range map[string]string{CryptoOwnerAsset: "gone", CryptoOwnerTarget: "t1"} {
			if _, _, ok, err := s.CryptoHostDetail(ctx, AllScope, kind, owner); err != nil || ok {
				t.Errorf("%s left the config and must be deleted: %v %v", owner, ok, err)
			}
		}
	}
	// A later report of the host replaces the expired probe endpoint.
	rec(CryptoProbeIn{Source: CryptoSourceAgent, Owner: "clean", At: cryptoT0.Add(2 * time.Hour), Endpoints: []CryptoEndpointIn{agent}})
	check("clean", CryptoOwnerHost, "NONE", CryptoStatusOK, 1)
}
