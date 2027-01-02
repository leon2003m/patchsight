package web

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
)

var cryptoSeedAt = time.Date(2026, 12, 4, 9, 30, 0, 0, time.UTC)

func cobs(cat, alg, param string, bits int) store.CryptoObsIn {
	fp := ""
	if cat == "pubkey" {
		fp = fmt.Sprintf("%064x", bits+len(alg))
	}
	return store.CryptoObsIn{Category: cat, Algorithm: alg, Param: param, Bits: bits, Fingerprint: fp}
}

func cep(port int, proto, sni string, obs ...store.CryptoObsIn) store.CryptoEndpointIn {
	return store.CryptoEndpointIn{IP: "192.0.2.10", Port: port, Protocol: proto, SNI: sni, Status: store.CryptoStatusOK, Obs: obs}
}

// seedCrypto records a realistic mix: RSA 2048 and 4096, ECDSA P-256, Ed25519, a post-quantum
// hybrid key exchange, a TLS 1.0 endpoint, ssh-rsa, an unreadable endpoint and an UNKNOWN host.
// first is the owner of the first two endpoints (a host that exists in the fixture).
func seedCrypto(t testing.TB, st *store.Store, first string) {
	t.Helper()
	ctx := context.Background()
	rec := func(owner string, eps ...store.CryptoEndpointIn) {
		t.Helper()
		if err := st.RecordCryptoProbe(ctx, store.CryptoProbeIn{OwnerKind: store.CryptoOwnerHost, Owner: owner, At: cryptoSeedAt, Probed: 6, Endpoints: eps}); err != nil {
			t.Fatal(err)
		}
	}
	rec(first,
		cep(443, "tls", "www.example.test", cobs("pubkey", "rsa", "2048", 2048), cobs("signature", "sha256-rsa", "", 0), cobs("kex", "ecdhe-x25519", "", 0),
			cobs("protocol", "tls1.3", "", 0), cobs("cipher", "aes256-gcm", "", 0)),
		cep(22, "ssh", "", cobs("pubkey", "ed25519", "", 256), cobs("signature", "ssh-ed25519", "", 0), cobs("kex", "curve25519-sha256", "", 0),
			cobs("cipher", "aes256-ctr", "", 0), cobs("mac", "hmac-sha2-256", "", 0)))
	rec("host-b.example.test",
		cep(443, "tls", "", cobs("pubkey", "ecdsa", "P-256", 256), cobs("kex", "x25519mlkem768-hybrid", "", 0), cobs("kex", "ecdhe-x25519", "", 0), cobs("protocol", "tls1.3", "", 0)))
	rec("host-c.example.test",
		cep(443, "tls", "", cobs("pubkey", "rsa", "4096", 4096), cobs("protocol", "tls1.0", "", 0), cobs("cipher", "aes128-cbc", "", 0), cobs("kex", "ecdhe-secp256r1", "", 0)),
		cep(22, "ssh", "", cobs("pubkey", "rsa", "4096", 4096), cobs("signature", "ssh-rsa", "", 0), cobs("kex", "dh-group14", "", 0)),
		store.CryptoEndpointIn{IP: "192.0.2.10", Port: 8443, Protocol: "tls", Status: store.CryptoStatusError, Error: "handshake failed"})
	rec("host-e.example.test", cep(443, "tls", "", cobs("pubkey", "rsa", "2048", 2048), cobs("kex", "ecdhe-x25519", "", 0)))
	rec("host-f.example.test", cep(25, "starttls-smtp", "", cobs("protocol", "plaintext", "", 0)))
	if err := st.RecordCryptoProbe(ctx, store.CryptoProbeIn{OwnerKind: store.CryptoOwnerHost, Owner: "host-d.example.test", At: cryptoSeedAt, Probed: 8}); err != nil {
		t.Fatal(err)
	}
	if err := st.RefreshCryptoRollup(ctx); err != nil {
		t.Fatal(err)
	}
}

// cryptoHostOrder returns the host names in the endpoint table of a /cryptography body, in order.
var cryptoHostCell = regexp.MustCompile(`data-label="Host"><a href="/hosts/([^"]+)"`)

func cryptoRowHosts(body string) []string {
	// the endpoint table only: the "not covered" table follows it
	if i := strings.Index(body, `id="endpoints"`); i >= 0 {
		body = body[i:]
	}
	if i := strings.Index(body, `id="notcovered"`); i >= 0 {
		body = body[:i]
	}
	var out []string
	for _, m := range cryptoHostCell.FindAllStringSubmatch(body, -1) {
		out = append(out, m[1])
	}
	return out
}

func cryptoGet(t *testing.T, e *env, path string) string {
	t.Helper()
	w := do(e, "GET", path, viewer, nil)
	if w.Code != 200 {
		t.Fatalf("GET %s: status %d", path, w.Code)
	}
	return w.Body.String()
}

func TestCryptoOverviewAndFilters(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	seedCrypto(t, e.st, "web1")
	body := cryptoGet(t, e, "/cryptography")
	for _, want := range []string{"Endpoints by verdict", "Algorithms in use", "Quantum-vulnerable, no post-quantum key exchange", `href="/hosts/web1"`, `href="/hosts/host-b.example.test"`,
		"UNKNOWN", "Probed hosts without a usable result", "host-d.example.test", "No reachable cryptography port answered.", `href="/cryptography/libraries"`, "ed25519", "x25519mlkem768-hybrid"} {
		if !strings.Contains(body, want) {
			t.Errorf("/cryptography lacks %q", want)
		}
	}
	if !strings.Contains(body, `class="on" aria-current="page" href="/cryptography"`) && !strings.Contains(body, `href="/cryptography">Crypto</a>`) {
		t.Error("no Crypto nav entry")
	}
	// worst first by default: the HIGH endpoints come before the MEDIUM ones
	hosts := cryptoRowHosts(body)
	if len(hosts) != 8 { // 2 + 1 + 3 + 1 + 1 endpoints; host-d has none
		t.Fatalf("endpoint rows: %v", hosts)
	}
	if hosts[0] != "host-c.example.test" {
		t.Errorf("worst endpoint first, got %v", hosts)
	}
	for _, c := range []struct {
		q    string
		want []string
		not  []string
	}{
		{"verdict=HIGH", []string{"host-c.example.test"}, []string{"host-b.example.test", "host-e.example.test"}},
		{"verdict=info", []string{}, []string{"host-c.example.test"}},
		{"category=pubkey&algorithm=rsa", []string{"web1", "host-c.example.test", "host-e.example.test"}, []string{"host-b.example.test"}},
		{"algorithm=rsa&param=4096", []string{"host-c.example.test"}, []string{"web1", "host-e.example.test"}},
		{"category=kex&algorithm=x25519mlkem768-hybrid", []string{"host-b.example.test"}, []string{"web1"}},
		{"host=HOST-B", []string{"host-b.example.test"}, []string{"web1", "host-c.example.test"}},
		{"qv=1", []string{"web1", "host-c.example.test", "host-e.example.test"}, []string{"host-b.example.test"}},
		{"verdict=bogus&category=bogus", []string{"web1", "host-b.example.test", "host-c.example.test"}, nil},
	} {
		got := strings.Join(cryptoRowHosts(cryptoGet(t, e, "/cryptography?"+c.q)), " ")
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: missing %s in %q", c.q, w, got)
			}
		}
		for _, n := range c.not {
			if strings.Contains(got, n) {
				t.Errorf("%s: unexpected %s in %q", c.q, n, got)
			}
		}
	}
	if b := cryptoGet(t, e, "/cryptography?verdict=INFO"); !strings.Contains(b, "No endpoint matches these filters.") {
		t.Error("empty filter result has no message")
	}
	// an algorithm row links to the filtered endpoint list
	if !strings.Contains(body, `href="/cryptography?algorithm=rsa&amp;category=pubkey&amp;param=4096#endpoints"`) {
		t.Error("algorithm row has no link to the filtered list")
	}
	// the filter survives in the sort links of the endpoint table
	if b := cryptoGet(t, e, "/cryptography?verdict=MEDIUM"); !strings.Contains(b, "e_sort=host") || !strings.Contains(b, "verdict=MEDIUM") {
		t.Error("sort links lose the filter")
	}
}

func TestCryptoSortingAndPaging(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	seedCrypto(t, e.st, "web1")
	asc := cryptoRowHosts(cryptoGet(t, e, "/cryptography?e_sort=host&e_dir=asc"))
	desc := cryptoRowHosts(cryptoGet(t, e, "/cryptography?e_sort=host&e_dir=desc"))
	if len(asc) == 0 || asc[0] != "host-b.example.test" || desc[0] != "web1" {
		t.Errorf("sort by host: asc %v desc %v", asc, desc)
	}
	for _, key := range []string{"port", "protocol", "verdict", "alg", "kex", "last_seen"} {
		for _, dir := range []string{"asc", "desc"} {
			cryptoGet(t, e, "/cryptography?e_sort="+key+"&e_dir="+dir)
		}
	}
	for _, key := range []string{"severity", "category", "algorithm", "param", "endpoints", "hosts"} {
		cryptoGet(t, e, "/cryptography?a_sort="+key+"&a_dir=desc")
	}
	cryptoGet(t, e, "/cryptography?e_sort=nope;drop&a_sort=x")
	// the algorithm table sorts over all rows: by endpoints, descending, rsa/2048 (web1 and host-e) leads the pubkeys
	b := cryptoGet(t, e, "/cryptography?a_sort=endpoints&a_dir=desc")
	if i, j := strings.Index(b, `<strong>ecdhe-x25519</strong>`), strings.Index(b, `<strong>aes256-ctr</strong>`); i < 0 || j < 0 || i > j {
		t.Errorf("algorithms by endpoints desc: ecdhe-x25519 at %d, aes256-ctr at %d", i, j)
	}
	// every header of the two tables is a server sort link
	for _, h := range []string{"Worst verdict", "Key exchange", "Last scan", "Endpoints", "Parameter"} {
		if !strings.Contains(b, `class="sortlink"`) || !strings.Contains(b, h) {
			t.Errorf("header %q missing", h)
		}
	}

	// paging: 30 more endpoints, 25 per page
	ctx := context.Background()
	for i := 0; i < 30; i++ {
		err := e.st.RecordCryptoProbe(ctx, store.CryptoProbeIn{OwnerKind: store.CryptoOwnerHost, Owner: fmt.Sprintf("bulk-%02d.example.test", i), At: cryptoSeedAt, Probed: 1,
			Endpoints: []store.CryptoEndpointIn{cep(443, "tls", "", cobs("pubkey", "ecdsa", "P-256", 256))}})
		if err != nil {
			t.Fatal(err)
		}
	}
	p1 := cryptoGet(t, e, "/cryptography?host=bulk&e_sort=host&e_dir=asc&e_per=25")
	if n := len(cryptoRowHosts(p1)); n != 25 {
		t.Fatalf("page 1 has %d rows", n)
	}
	if !strings.Contains(p1, "1&ndash;25 of 30") || !strings.Contains(p1, `rel="next"`) || !strings.Contains(p1, "Items per page") {
		t.Error("page 1 lacks the pager or the page size selector")
	}
	p2 := cryptoRowHosts(cryptoGet(t, e, "/cryptography?host=bulk&e_sort=host&e_dir=asc&e_per=25&e_page=2"))
	if len(p2) != 5 || p2[0] != "bulk-25.example.test" {
		t.Errorf("page 2: %v", p2)
	}
	// the alg table pages apart: its page parameter does not move the endpoint table
	if n := len(cryptoRowHosts(cryptoGet(t, e, "/cryptography?host=bulk&e_per=25&a_page=2"))); n != 25 {
		t.Errorf("a_page moved the endpoint table: %d rows", n)
	}
}

func TestCryptoEmptyState(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	b := cryptoGet(t, e, "/cryptography")
	if !strings.Contains(b, "No cryptography scan result yet.") || !strings.Contains(b, "not a clean result") {
		t.Error("empty state text missing")
	}
	if strings.Contains(cryptoGet(t, e, "/hosts/web1"), `id="crypto"`) {
		t.Error("host page shows a Crypto card without any crypto data")
	}
	if strings.Contains(cryptoGet(t, e, "/"), "Cryptography inventory") {
		t.Error("start page shows the crypto tile without any crypto data")
	}
}

func cryptoEndpointID(t *testing.T, st *store.Store, owner string, port int) int64 {
	t.Helper()
	p, err := st.ListCryptoEndpoints(context.Background(), store.AllScope, store.CryptoFilter{Host: owner, Port: port}, store.CryptoSort{}, store.CryptoPage{})
	if err != nil || len(p.Rows) == 0 {
		t.Fatalf("endpoint %s:%d: %v", owner, port, err)
	}
	return p.Rows[0].ID
}

func TestCryptoEndpointDetail(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	seedCrypto(t, e.st, "web1")
	id := cryptoEndpointID(t, e.st, "host-c.example.test", 22)
	b := cryptoGet(t, e, fmt.Sprintf("/cryptography/endpoints/%d", id))
	for _, want := range []string{"host-c.example.test:22 ssh", "HIGH", "ssh-rsa", "ssh-rsa is RSA with SHA-1", "dh-group14", "quantum-vulnerable",
		"4096", `href="/hosts/host-c.example.test"`, `<a href="/cryptography">Cryptography</a>`} {
		if !strings.Contains(b, want) {
			t.Errorf("endpoint detail lacks %q", want)
		}
	}
	// the unreadable endpoint says it is unknown, not clean
	idErr := cryptoEndpointID(t, e.st, "host-c.example.test", 8443)
	b = cryptoGet(t, e, fmt.Sprintf("/cryptography/endpoints/%d", idErr))
	if !strings.Contains(b, "UNKNOWN") || !strings.Contains(b, "UNKNOWN is not clean") || !strings.Contains(b, "handshake failed") {
		t.Error("error endpoint is not shown as unknown")
	}
	for _, p := range []string{"/cryptography/endpoints/0", "/cryptography/endpoints/abc", "/cryptography/endpoints/99999", "/cryptography/endpoints/-1"} {
		if w := do(e, "GET", p, viewer, nil); w.Code != 404 {
			t.Errorf("%s: status %d, want 404", p, w.Code)
		}
	}
	if w := do(e, "GET", "/cryptography", nil, nil); w.Code == 200 {
		t.Error("/cryptography answers without authentication")
	}
}

func TestCryptoEndpointLongListFolds(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	var obs []store.CryptoObsIn
	for i := 0; i < 20; i++ {
		obs = append(obs, cobs("cipher", fmt.Sprintf("cipher-%02d-cbc", i), "", 0))
	}
	err := e.st.RecordCryptoProbe(context.Background(), store.CryptoProbeIn{OwnerKind: store.CryptoOwnerHost, Owner: "host-a.example.test", At: cryptoSeedAt, Probed: 1,
		Endpoints: []store.CryptoEndpointIn{cep(443, "tls", "", obs...)}})
	if err != nil {
		t.Fatal(err)
	}
	b := cryptoGet(t, e, fmt.Sprintf("/cryptography/endpoints/%d", cryptoEndpointID(t, e.st, "host-a.example.test", 443)))
	if !strings.Contains(b, "8 more observations") || !strings.Contains(b, `<details class="fold">`) {
		t.Error("long observation list is not folded")
	}
	if !strings.Contains(b, "cipher-19-cbc") {
		t.Error("folded observations are missing")
	}
}

func TestCryptoHostCardAndStartTile(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	seedCrypto(t, e.st, "web1")
	id := cryptoEndpointID(t, e.st, "web1", 443)
	b := cryptoGet(t, e, "/hosts/web1")
	for _, want := range []string{`id="crypto"`, fmt.Sprintf(`href="/cryptography/endpoints/%d"`, id), "RSA 2048", "ED25519 256", "MEDIUM", "quantum-vulnerable"} {
		if !strings.Contains(b, want) {
			t.Errorf("host page lacks %q", want)
		}
	}
	s := cryptoGet(t, e, "/")
	for _, want := range []string{"Cryptography inventory", `href="/cryptography?verdict=HIGH#endpoints"`, `href="/cryptography?qv=1#endpoints"`, "not covered by the cryptography scan"} {
		if !strings.Contains(s, want) {
			t.Errorf("start page lacks %q", want)
		}
	}
	// the tile numbers are the fleet counts
	f, err := e.st.CryptoFleetCounts(context.Background(), store.AllScope)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s, fmt.Sprintf(`<span class="tn">%d</span><span class="tl"><span class="chip chip-crit">HIGH</span>`, f.Endpoints["HIGH"])) {
		t.Errorf("HIGH tile does not show %d", f.Endpoints["HIGH"])
	}
}

func TestCryptoHostCardUnprobedHost(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	seedCrypto(t, e.st, "web2")
	b := cryptoGet(t, e, "/hosts/web1")
	if !strings.Contains(b, `id="crypto"`) || !strings.Contains(b, "The cryptography scanner has not probed this host yet.") || !strings.Contains(b, "not clean") {
		t.Error("an unprobed host must say UNKNOWN, not show nothing")
	}
}

func TestCryptoPlaintextEndpoint(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	seedCrypto(t, e.st, "web1")
	b := cryptoGet(t, e, "/cryptography?host=host-f")
	for _, want := range []string{"HIGH", "plaintext: no TLS", "none (not encrypted)", "starttls-smtp"} {
		if !strings.Contains(b, want) {
			t.Errorf("/cryptography lacks %q for a plaintext endpoint", want)
		}
	}
	d := cryptoGet(t, e, fmt.Sprintf("/cryptography/endpoints/%d", cryptoEndpointID(t, e.st, "host-f.example.test", 25)))
	for _, want := range []string{"This service does not offer TLS.", "the service does not offer TLS: traffic is not encrypted", "plaintext"} {
		if !strings.Contains(d, want) {
			t.Errorf("endpoint page lacks %q", want)
		}
	}
	if strings.Contains(cryptoGet(t, e, "/cryptography/endpoints/"+fmt.Sprint(cryptoEndpointID(t, e.st, "web1", 443))), "This service does not offer TLS.") {
		t.Error("a TLS endpoint is shown as plaintext")
	}
}
