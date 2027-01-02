package collector

import (
	"bytes"
	"context"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
	"patchsight/internal/zabbix"
)

// cryptoItem value as pw-crypto-scan.sh writes it (generated is filled in per test).
func cryptoValue(generated time.Time, extra string) string {
	return `#pw-v1 crypto
{"format":1,"generated":"` + generated.Format(time.RFC3339) + `","openssl":{"present":true,"version":"OpenSSL 3.0.11 19 Sep 2023","config_found":true,"seclevel":2,"settings":[{"k":"MinProtocol","v":"TLSv1.2"}],"crypto_policy":""},"ssh":{"present":false},"tls":{"ports_total":1,"ports_tested":1,"handshakes":9,"untested_versions":[],"plain_ports":[],"endpoints":[{"port":443,"addr":"*","starttls":"","status":"ok","reason":"","versions":["tls1.2"` + extra + `],"suites":[{"v":"tls1.2","s":"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384","t":"X25519, 253 bits"}],"groups":["X25519"],"chain":[{"alg":"rsa","bits":2048,"curve":"","sigalg":"sha256WithRSAEncryption","fp":"cd","subject":"CN=a","issuer":"CN=a","sans":[],"not_after":""}],"notes":[]}]},"certfiles":[],"errors":[]}
`
}

// skipKeySrc hides one item key of one host, as if the template item were not linked there.
type skipKeySrc struct {
	*fakeSrc
	skip map[string]bool // host id + "-" + key
}

func (s skipKeySrc) Items(ctx context.Context, ids, keys []string) ([]zabbix.Item, error) {
	items, err := s.fakeSrc.Items(ctx, ids, keys)
	var out []zabbix.Item
	for _, it := range items {
		if !s.skip[it.HostID+"-"+it.Key] {
			out = append(out, it)
		}
	}
	return out, err
}

type cryptoEnv struct {
	t   *testing.T
	st  *store.Store
	src *fakeSrc
	c   *Collector
	now time.Time
	log *bytes.Buffer
}

func newCryptoEnv(t *testing.T, skip map[string]bool) *cryptoEnv {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	st.SetClock(func() time.Time { return now })
	logs := &bytes.Buffer{}
	vals := map[string]string{}
	hosts := []zabbix.Host{{ID: "1", Name: "web1"}, {ID: "2", Name: "web2"}, {ID: "3", Name: "web3"}, {ID: "4", Name: "web4"}}
	for _, h := range hosts {
		vals[h.ID+"-"+KeyDpkg] = "#pw-v1 dpkg\nbash\t5\tamd64\tbash\t5\n"
		vals[h.ID+"-"+KeyUpgradable] = "#pw-v1 apt-upgradable\n"
	}
	src := &fakeSrc{hosts: hosts, values: vals, now: func() time.Time { return now }, clocks: map[string]time.Time{}, unsupported: map[string]bool{}}
	c := &Collector{Src: skipKeySrc{src, skip}, Store: st, Log: slog.New(slog.NewTextHandler(logs, nil)), now: func() time.Time { return now },
		CryptoAgent: true, CryptoMaxAge: 72 * time.Hour}
	return &cryptoEnv{t, st, src, c, now, logs}
}

func (e *cryptoEnv) once() {
	e.t.Helper()
	if err := e.c.Once(context.Background()); err != nil {
		e.t.Fatal(err)
	}
}

func (e *cryptoEnv) host(name string) (store.CryptoHost, bool) {
	e.t.Helper()
	h, _, ok, err := e.st.CryptoHostDetail(context.Background(), store.AllScope, store.CryptoOwnerHost, name)
	if err != nil {
		e.t.Fatal(err)
	}
	return h, ok
}

func TestCryptoItemIngest(t *testing.T) {
	e := newCryptoEnv(t, map[string]bool{"4-" + KeyCrypto: true})
	e.src.values["1-"+KeyCrypto] = cryptoValue(e.now.Add(-2*time.Hour), "")   // good, fresh
	e.src.values["2-"+KeyCrypto] = cryptoValue(e.now.Add(-100*time.Hour), "") // older than 72 h
	e.src.values["3-"+KeyCrypto] = "pw-crypto.sh failed with exit status 1"   // script failed on the host
	e.once()

	h, ok := e.host("web1")
	if !ok || h.Source != store.CryptoSourceAgent || h.Status != "ok" || h.Verdict != "MEDIUM" || h.Endpoints < 2 {
		t.Fatalf("web1 (rsa 2048 + ecdhe: MEDIUM from the policy): %+v", h)
	}
	if !strings.HasPrefix(h.LastProbe, "2026-12-06T10:00:00") {
		t.Errorf("last probe is the time of the scan on the host: %s", h.LastProbe)
	}
	for name, want := range map[string]string{"web2": "older than the limit", "web3": "agent script"} {
		h, ok := e.host(name)
		if !ok || h.Verdict != "UNKNOWN" || h.Status != store.CryptoHostNoAgent || !strings.Contains(h.Note, want) {
			t.Errorf("%s must be not covered with a reason: ok=%v %+v", name, ok, h)
		}
	}
	// web4 has no crypto item at all: no row, and the fleet counts it as not probed yet (UNKNOWN too).
	if _, ok := e.host("web4"); ok {
		t.Error("web4 has no crypto item: it must have no row")
	}
	f, err := e.st.CryptoFleetCounts(context.Background(), store.AllScope)
	if err != nil || f.Unprobed != 1 || f.UnknownTotal != 3 || f.Hosts["MEDIUM"] != 1 {
		t.Errorf("fleet %+v err=%v", f, err)
	}
	if run, _ := e.st.CryptoLastRun(context.Background()); run.End == "" || run.Owners != 4 {
		t.Errorf("run info %+v", run)
	}

	// Second refresh with the same scan: nothing is rewritten (last probe stays the scan time).
	e.once()
	if h2, _ := e.host("web1"); h2.LastProbe != h.LastProbe {
		t.Errorf("same scan stored again: %s -> %s", h.LastProbe, h2.LastProbe)
	}

	// A new scan with TLS 1.0 enabled: the host turns HIGH. web2 recovers, web3 stays not covered.
	e.now = e.now.Add(24 * time.Hour)
	e.src.now = func() time.Time { return e.now }
	e.c.now = func() time.Time { return e.now }
	e.src.values["1-"+KeyCrypto] = cryptoValue(e.now.Add(-time.Hour), `,"tls1.0"`)
	e.src.values["2-"+KeyCrypto] = cryptoValue(e.now.Add(-time.Hour), "")
	e.once()
	if h, _ := e.host("web1"); h.Verdict != "HIGH" {
		t.Errorf("web1 with TLS 1.0: %s", h.Verdict)
	}
	if h, _ := e.host("web2"); h.Verdict != "MEDIUM" || h.Status != "ok" {
		t.Errorf("web2 recovered: %+v", h)
	}
	if h, _ := e.host("web3"); h.Verdict != "UNKNOWN" {
		t.Errorf("web3: %+v", h)
	}

	// The item turns unsupported on web1: its old data must not stay current.
	e.src.unsupported["1-"+KeyCrypto] = true
	e.once()
	h, _ = e.host("web1")
	// Never quieter than what is known: the old HIGH finding stays, the host is marked as not covered.
	if h.Verdict != "HIGH" || h.Status != store.CryptoHostNoAgent {
		t.Errorf("web1 after the item failed: %+v", h)
	}
}

func TestCryptoItemOffByDefault(t *testing.T) {
	e := newCryptoEnv(t, nil)
	e.c.CryptoAgent = false
	e.src.values["1-"+KeyCrypto] = cryptoValue(e.now, "")
	e.once()
	if _, ok := e.host("web1"); ok {
		t.Error("with [crypto] off the item must not be read")
	}
}
