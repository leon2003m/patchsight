package cryptoscan

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"patchsight/internal/cryptopolicy"
	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

var agentT0 = time.Date(2026, 12, 6, 2, 0, 0, 0, time.UTC)

// weakScan is what a badly configured host reports: TLS 1.0, a 1024-bit DH group, an RSA 1024
// certificate with a SHA-1 signature, a loose openssl.cnf and an sshd with old algorithms.
func weakScan() inventory.CryptoScan {
	sl := 0
	return inventory.CryptoScan{
		Format: 1, Generated: agentT0.Format(time.RFC3339),
		OpenSSL: inventory.CryptoOpenSSL{Present: true, Version: "OpenSSL 3.0.11 19 Sep 2023", ConfigFound: true, SecLevel: &sl,
			Settings: []inventory.CryptoSetting{{K: "MinProtocol", V: "TLSv1"}, {K: "CipherString", V: "DEFAULT:@SECLEVEL=0"}}},
		SSH: inventory.CryptoSSH{Present: true, Ports: []int{22},
			Kex:               []string{"curve25519-sha256", "diffie-hellman-group1-sha1"},
			Ciphers:           []string{"aes256-gcm@openssh.com", "3des-cbc"},
			MACs:              []string{"hmac-sha2-256-etm@openssh.com", "hmac-md5"},
			HostKeyAlgorithms: []string{"ssh-ed25519", "ssh-rsa"},
			HostKeys:          []inventory.CryptoHostKey{{Type: "rsa", Bits: 1024, Fingerprint: "aa"}, {Type: "ed25519", Bits: 256, Fingerprint: "bb"}}},
		TLS: inventory.CryptoTLS{PortsTotal: 2, PortsTested: 2, PlainPorts: []int{3306}, UntestedVersions: []string{"ssl3.0"},
			Endpoints: []inventory.CryptoTLSPort{{
				Port: 443, Addr: "*", Status: "ok", Versions: []string{"tls1.3", "tls1.2", "tls1.0"},
				Suites: []inventory.CryptoSuite{
					{Version: "tls1.3", Name: "TLS_AES_256_GCM_SHA384", Temp: "X25519MLKEM768"},
					{Version: "tls1.2", Name: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", Temp: "DH, 1024 bits"},
					{Version: "tls1.2", Name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", Temp: "ECDH, prime256v1, 256 bits"},
					{Version: "tls1.2", Name: "TLS_RSA_WITH_AES_128_CBC_SHA"},
				},
				Groups: []string{"X25519", "P-256", "ffdhe2048", "X25519MLKEM768"},
				Chain: []inventory.CryptoCert{{Alg: "rsa", Bits: 1024, SigAlg: "sha1WithRSAEncryption", Fingerprint: "cc",
					Subject: "CN=host-a.example.test", Issuer: "CN=host-a.example.test"}},
			}, {Port: 8443, Addr: "192.0.2.5", Status: "error", Reason: "no answer within 5s"}}},
	}
}

func obsKey(o store.CryptoObsIn) string { return o.Category + "/" + o.Algorithm + "/" + o.Param }

func endpointOf(t *testing.T, p store.CryptoProbeIn, proto string, port int) store.CryptoEndpointIn {
	t.Helper()
	for _, e := range p.Endpoints {
		if e.Protocol == proto && e.Port == port {
			return e
		}
	}
	t.Fatalf("no endpoint %s/%d in %d endpoints", proto, port, len(p.Endpoints))
	return store.CryptoEndpointIn{}
}

func epHasObs(e store.CryptoEndpointIn, key string) bool {
	for _, o := range e.Obs {
		if obsKey(o) == key {
			return true
		}
	}
	return false
}

func TestAgentProbeMapsToNetworkNames(t *testing.T) {
	p := AgentProbe("host-a", agentT0, weakScan())
	if p.Source != store.CryptoSourceAgent || p.OwnerKind != store.CryptoOwnerHost || p.Owner != "host-a" {
		t.Fatalf("probe header %+v", p)
	}
	tlsEp := endpointOf(t, p, "tls", 443)
	for _, want := range []string{
		"protocol/tls1.0/", "protocol/tls1.2/", "protocol/tls1.3/",
		"cipher/aes256-gcm/", "cipher/aes128-cbc/", "mac/hmac-sha1/",
		"kex/dh-1024/1024",  // DHE with the group size from the host openssl
		"kex/ecdhe-p256/",   // ECDHE curve of a TLS 1.2 suite
		"kex/rsa-static/",   // a static RSA suite
		"kex/dh-2048/2048",  // ffdhe2048 group
		"kex/ecdhe-x25519/", // group
		"kex/x25519-mlkem768-hybrid/",
		"pubkey/rsa/1024", "signature/sha1withrsaencryption/",
		"port/tcp/443/tls",
	} {
		if !epHasObs(tlsEp, want) {
			t.Errorf("tls endpoint lacks %s; has %v", want, tlsEp.Obs)
		}
	}
	if epHasObs(tlsEp, "kex/dhe-rsa/") {
		t.Error("DHE must be recorded from the temp key, not as dhe-rsa without size")
	}
	if !strings.Contains(tlsEp.Notes, "ssl3.0 not testable") {
		t.Errorf("notes %q", tlsEp.Notes)
	}
	if bad := endpointOf(t, p, "tls", 8443); bad.Status != store.CryptoStatusError || !strings.Contains(bad.Error, "no answer") {
		t.Errorf("port that could not be read must be an error endpoint: %+v", bad)
	}
	ssh := endpointOf(t, p, "ssh", 22)
	for _, want := range []string{"protocol/ssh2/", "kex/dh-1024/1024", "kex/ecdhe-x25519/", "cipher/3des/", "mac/hmac-md5/", "signature/ssh-rsa/", "pubkey/rsa/1024", "pubkey/ed25519/"} {
		if !epHasObs(ssh, want) {
			t.Errorf("ssh endpoint lacks %s; has %v", want, ssh.Obs)
		}
	}
	sys := endpointOf(t, p, agentProtoOpenSSL, 0)
	for _, want := range []string{"protocol/tls1.0/", "protocol/openssl-seclevel-0/"} {
		if !epHasObs(sys, want) {
			t.Errorf("openssl endpoint lacks %s; has %v", want, sys.Obs)
		}
	}
	if !strings.Contains(p.Note, "3306") {
		t.Errorf("plain ports must be in the host note: %q", p.Note)
	}
}

func recordAgent(t *testing.T, s *store.Store, host string, sc inventory.CryptoScan) {
	t.Helper()
	if err := s.RecordCryptoProbe(context.Background(), AgentProbe(host, agentT0, sc)); err != nil {
		t.Fatal(err)
	}
}

func openAgentStore(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestAgentVerdictsFromPolicy(t *testing.T) {
	ctx := context.Background()
	s := openAgentStore(t)
	weak := weakScan()
	good := weakScan()
	good.OpenSSL.SecLevel = nil
	good.OpenSSL.Settings = []inventory.CryptoSetting{{K: "MinProtocol", V: "TLSv1.2"}}
	good.SSH = inventory.CryptoSSH{Present: true, Ports: []int{22}, Kex: []string{"mlkem768x25519-sha256"}, Ciphers: []string{"chacha20-poly1305@openssh.com"},
		MACs: []string{"hmac-sha2-512-etm@openssh.com"}, HostKeyAlgorithms: []string{"ssh-ed25519"}}
	good.TLS.PlainPorts, good.TLS.UntestedVersions = nil, nil
	good.TLS.Endpoints = []inventory.CryptoTLSPort{{Port: 443, Addr: "*", Status: "ok", Versions: []string{"tls1.3"},
		Suites: []inventory.CryptoSuite{{Version: "tls1.3", Name: "TLS_AES_256_GCM_SHA384"}}, Groups: []string{"X25519MLKEM768"}}}
	recordAgent(t, s, "host-weak", weak)
	recordAgent(t, s, "host-good", good)
	for host, want := range map[string]string{"host-weak": "HIGH", "host-good": "MEDIUM"} {
		h, eps, ok, err := s.CryptoHostDetail(ctx, store.AllScope, store.CryptoOwnerHost, host)
		if err != nil || !ok {
			t.Fatalf("%s: %v %v", host, ok, err)
		}
		if h.Verdict != want || h.Source != store.CryptoSourceAgent {
			t.Errorf("%s: verdict %s source %s, want %s from the agent", host, h.Verdict, h.Source, want)
		}
		for _, e := range eps {
			if e.Source != store.CryptoSourceAgent {
				t.Errorf("%s endpoint %s/%d source %q", host, e.Protocol, e.Port, e.Source)
			}
		}
	}
	// the weak host: the 1024-bit DH group, TLS 1.0 and SECLEVEL 0 are HIGH, with the rule that says why
	_, eps, _, _ := s.CryptoHostDetail(ctx, store.AllScope, store.CryptoOwnerHost, "host-weak")
	rules := map[string]bool{}
	for _, e := range eps {
		obsList, err := s.CryptoEndpointObservations(ctx, store.AllScope, e.ID, false)
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range obsList {
			rules[o.Rule] = true
		}
	}
	for _, r := range []string{"kex-dh-lt2048", "proto-tls10", "proto-openssl-seclevel0", "sig-sha1", "pubkey-rsa-lt2048", "cipher-3des"} {
		if !rules[r] {
			t.Errorf("rule %s did not fire", r)
		}
	}
	// A policy change re-rates the stored agent data without a new scan.
	pol, err := cryptopolicy.New([]cryptopolicy.Rule{{ID: "owner-ed25519", Category: "cipher", Algorithm: "chacha20", Severity: "HIGH", Reason: "owner decision"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	s.SetCryptoPolicy(pol)
	if changed, err := s.ReevaluateCrypto(ctx); err != nil || !changed {
		t.Fatalf("re-evaluate: %v %v", changed, err)
	}
	if h, _, _, _ := s.CryptoHostDetail(ctx, store.AllScope, store.CryptoOwnerHost, "host-good"); h.Verdict != "HIGH" {
		t.Errorf("host-good after the owner rule on chacha20: %s", h.Verdict)
	}
	if h, _, _, _ := s.CryptoHostDetail(ctx, store.AllScope, store.CryptoOwnerHost, "host-weak"); h.Verdict != "HIGH" {
		t.Errorf("host-weak after policy change: %s", h.Verdict)
	}
}

func TestAgentGapNeverClean(t *testing.T) {
	ctx := context.Background()
	s := openAgentStore(t)
	good := weakScan()
	good.SSH, good.TLS.Endpoints, good.TLS.PlainPorts = inventory.CryptoSSH{}, nil, nil
	good.OpenSSL.SecLevel, good.OpenSSL.Settings = nil, nil
	recordAgent(t, s, "host-ok", good)
	if h, _, _, _ := s.CryptoHostDetail(ctx, store.AllScope, store.CryptoOwnerHost, "host-ok"); h.Verdict != "NONE" {
		t.Fatalf("a host with only a clean openssl is clean: %s", h.Verdict)
	}
	// The item turns old: the host becomes UNKNOWN and keeps its endpoints as errors.
	n, err := s.RecordCryptoAgentGaps(ctx, map[string]store.CryptoAgentGap{"host-ok": {Reason: "older than the limit"}}, agentT0.Add(100*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("gaps: %d %v", n, err)
	}
	h, eps, _, _ := s.CryptoHostDetail(ctx, store.AllScope, store.CryptoOwnerHost, "host-ok")
	if h.Verdict != "UNKNOWN" || h.Status != store.CryptoHostNoAgent || !strings.Contains(h.Note, "older") || len(eps) == 0 || eps[0].Status != store.CryptoStatusError {
		t.Errorf("host after gap: %+v eps=%+v", h, eps)
	}
	// Same reason again: nothing is written.
	if n, _ := s.RecordCryptoAgentGaps(ctx, map[string]store.CryptoAgentGap{"host-ok": {Reason: "older than the limit"}}, agentT0.Add(101*time.Hour)); n != 0 {
		t.Errorf("a repeated gap must not write again: %d", n)
	}
	// A host that never had data gets a row only when Create is set; else it stays "not probed yet".
	n, _ = s.RecordCryptoAgentGaps(ctx, map[string]store.CryptoAgentGap{"host-new": {Reason: "no item"}, "host-item": {Reason: "unreadable", Create: true}}, agentT0)
	if n != 1 {
		t.Errorf("only the Create gap makes a row: %d", n)
	}
	if _, _, ok, _ := s.CryptoHostDetail(ctx, store.AllScope, store.CryptoOwnerHost, "host-new"); ok {
		t.Error("host without the item must have no crypto row")
	}
	f, err := s.CryptoFleetCounts(ctx, store.AllScope)
	if err != nil || f.Hosts["UNKNOWN"] != 2 {
		t.Errorf("fleet %+v %v", f, err)
	}
	// New data brings the host back.
	recordAgent(t, s, "host-ok", good)
	if h, _, _, _ := s.CryptoHostDetail(ctx, store.AllScope, store.CryptoOwnerHost, "host-ok"); h.Verdict != "NONE" || h.Status != "ok" {
		t.Errorf("after new data: %+v", h)
	}
}

func TestAgentAndNetworkSourcesStaySeparate(t *testing.T) {
	ctx := context.Background()
	s := openAgentStore(t)
	recordAgent(t, s, "host-a", weakScan())
	// The network probe sees one TLS port and nothing else: it must not close the endpoints of the agent.
	net := store.CryptoProbeIn{OwnerKind: store.CryptoOwnerHost, Owner: "host-a", At: agentT0.Add(time.Hour), Probed: 1,
		Endpoints: []store.CryptoEndpointIn{{IP: "192.0.2.5", Port: 443, Protocol: "tls", Status: store.CryptoStatusOK,
			Obs: []store.CryptoObsIn{{Category: "protocol", Algorithm: "tls1.3"}}}}}
	if err := s.RecordCryptoProbe(ctx, net); err != nil {
		t.Fatal(err)
	}
	h, eps, _, _ := s.CryptoHostDetail(ctx, store.AllScope, store.CryptoOwnerHost, "host-a")
	closed, sources := 0, map[string]int{}
	for _, e := range eps {
		if e.Status == store.CryptoStatusClosed {
			closed++
		}
		sources[e.Source]++
	}
	if closed != 0 || sources[store.CryptoSourceAgent] == 0 || sources[store.CryptoSourceNetwork] != 1 || h.Verdict != "HIGH" {
		t.Errorf("closed=%d sources=%v verdict=%s", closed, sources, h.Verdict)
	}
	// A network probe that finds nothing does not make a host with agent data "no-reachable-port".
	if err := s.RecordCryptoProbe(ctx, store.CryptoProbeIn{OwnerKind: store.CryptoOwnerHost, Owner: "host-a", At: agentT0.Add(2 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if h, _, _, _ := s.CryptoHostDetail(ctx, store.AllScope, store.CryptoOwnerHost, "host-a"); h.Status != "ok" {
		t.Errorf("host status %q", h.Status)
	}
}

func TestParseCryptoRoundTrip(t *testing.T) {
	b, err := json.Marshal(weakScan())
	if err != nil {
		t.Fatal(err)
	}
	got, err := inventory.ParseCrypto("#pw-v1 crypto\n" + string(b) + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if !got.GeneratedAt.Equal(agentT0) || len(got.TLS.Endpoints) != 2 || got.SSH.HostKeys[0].Bits != 1024 {
		t.Errorf("round trip %+v", got)
	}
}

// Two listeners on one port (different addresses) are two endpoints. The server must keep both and
// must not merge them by port.
func TestAgentSamePortTwoAddressesStayTwoEndpoints(t *testing.T) {
	s := weakScan()
	s.TLS.Endpoints = []inventory.CryptoTLSPort{
		{Port: 8443, Addr: "127.0.0.1", Status: "ok", Versions: []string{"tls1.3"}},
		{Port: 8443, Addr: "10.0.0.5", Status: "error", Reason: "no answer within 5s"},
	}
	p := AgentProbe("host-a", agentT0, s)
	ips := map[string]string{}
	for _, e := range p.Endpoints {
		if e.Port == 8443 {
			ips[e.IP] = e.Status
		}
	}
	if len(ips) != 2 || ips["127.0.0.1"] != store.CryptoStatusOK || ips["10.0.0.5"] != store.CryptoStatusError {
		t.Fatalf("want both endpoints of port 8443 with their own status, got %v", ips)
	}
}

func TestAgentProbeBoundsHostileLists(t *testing.T) {
	s := weakScan()
	s.TLS.UntestedVersions = make([]string, 2_000_000)
	for i := range s.TLS.UntestedVersions[:1000] {
		s.TLS.UntestedVersions[i] = "v" + strings.Repeat("é", 100)
	}
	for i := range 200 {
		ep := s.TLS.Endpoints[0]
		ep.Port = 1000 + i
		ep.Notes = make([]string, 5000)
		s.TLS.Endpoints = append(s.TLS.Endpoints, ep)
	}
	start := time.Now()
	p := AgentProbe("h", agentT0, s)
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("slow: %v", d)
	}
	for _, e := range p.Endpoints {
		if len(e.Notes) > 900 || !utf8.ValidString(e.Notes) {
			t.Errorf("notes: len %d valid %v", len(e.Notes), utf8.ValidString(e.Notes))
		}
	}
}

func TestAgentCertSANsCapped(t *testing.T) {
	c := inventory.CryptoCert{Alg: "rsa", Bits: 1024, SigAlg: "sha1WithRSAEncryption", Fingerprint: "ab"}
	for range 10000 {
		c.SANs = append(c.SANs, "host.example")
	}
	for _, o := range agentCertObs([]inventory.CryptoCert{c}, "file") {
		var d certDetails
		if err := json.Unmarshal([]byte(o.Details), &d); err != nil {
			t.Fatal(err)
		}
		if len(d.SANs) != maxSANs {
			t.Errorf("sans = %d", len(d.SANs))
		}
	}
}

func TestShortTextRuneBoundary(t *testing.T) {
	for _, tc := range []struct {
		in   string
		n    int
		want string
	}{{"abc", 5, "abc"}, {"aéb", 2, "a"}, {"aéb", 3, "aé"}, {"日本", 4, "日"}} {
		if got := shortText(tc.in, tc.n); got != tc.want {
			t.Errorf("shortText(%q,%d) = %q, want %q", tc.in, tc.n, got, tc.want)
		}
	}
}
