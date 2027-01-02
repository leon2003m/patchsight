package cryptoscan

import (
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"patchsight/internal/cryptopolicy"
	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// runCmd runs a command and fails the test with its output when it fails.
func runCmd(t *testing.T, dir, name string, args ...string) {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// TestAgentScriptAgainstLocalServer runs the real host script (lab/agent/pw-crypto-scan.sh) against a
// throwaway openssl s_server on 127.0.0.1 that offers TLS 1.0 to 1.3 and DHE with a 1024-bit group,
// a sample "sshd -T" and a sample openssl.cnf, then reads the JSON with the PatchSight parser and
// rates it with the default policy. It needs bash, openssl, ssh-keygen and timeout; else it skips.
func TestAgentScriptAgainstLocalServer(t *testing.T) {
	for _, b := range []string{"bash", "openssl", "ssh-keygen", "timeout", "base64", "od"} {
		if _, err := exec.LookPath(b); err != nil {
			t.Skipf("%s not installed", b)
		}
	}
	script, err := filepath.Abs("../../lab/agent/pw-crypto-scan.sh")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	runCmd(t, dir, "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "k.pem", "-out", "c.pem", "-days", "2", "-subj", "/CN=localhost", "-sha256")
	runCmd(t, dir, "openssl", "dhparam", "-out", "dh.pem", "1024")
	hk := filepath.Join(dir, "hk")
	if err := os.Mkdir(hk, 0o700); err != nil {
		t.Fatal(err)
	}
	runCmd(t, dir, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", filepath.Join(hk, "ssh_host_ed25519_key"))
	runCmd(t, dir, "ssh-keygen", "-q", "-t", "rsa", "-b", "2048", "-N", "", "-f", filepath.Join(hk, "ssh_host_rsa_key"))

	port := freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := exec.CommandContext(ctx, "openssl", "s_server", "-accept", "127.0.0.1:"+strconv.Itoa(port), "-cert", filepath.Join(dir, "c.pem"),
		"-key", filepath.Join(dir, "k.pem"), "-dhparam", filepath.Join(dir, "dh.pem"), "-cipher", "ALL:@SECLEVEL=0", "-www")
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); _ = srv.Wait() }()
	ready := false
	for range 50 {
		if c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 200*time.Millisecond); err == nil {
			_ = c.Close()
			ready = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		t.Fatal("s_server did not start")
	}

	// A fake sshd that prints the recorded "sshd -T" sample with the test host key folder.
	sample, err := os.ReadFile("testdata/agent/sshd-T.txt")
	if err != nil {
		t.Fatal(err)
	}
	sampleFile := filepath.Join(dir, "sshd-T.txt")
	if err := os.WriteFile(sampleFile, bytes.ReplaceAll(sample, []byte("@HOSTKEYDIR@"), []byte(hk)), 0o600); err != nil {
		t.Fatal(err)
	}
	fakeSSHD := filepath.Join(dir, "sshd")
	if err := os.WriteFile(fakeSSHD, []byte("#!/bin/sh\ncat "+sampleFile+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	cnf, err := filepath.Abs("testdata/agent/openssl.cnf")
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "crypto.json")
	cmd := exec.Command("bash", script, out)
	cmd.Env = append(os.Environ(), "PW_CRYPTO_SSHD="+fakeSSHD, "PW_CRYPTO_OPENSSL_CNF="+cnf, "PW_CRYPTO_PORTS="+strconv.Itoa(port), "PW_CRYPTO_NO_CERTFILES=1")
	if g, err := exec.Command("id", "-gn").Output(); err == nil {
		cmd.Env = append(cmd.Env, "PW_AGENT_GROUP="+strings.TrimSpace(string(g)))
	}
	started := time.Now()
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("script: %v\n%s", err, b)
	}
	if d := time.Since(started); d > 90*time.Second {
		t.Errorf("the scan of one port took %s", d)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(out); st.Mode().Perm() != 0o640 {
		t.Errorf("output mode %v (want 0640: root and the agent group only)", st.Mode().Perm())
	}
	scan, err := inventory.ParseCrypto(string(raw))
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, raw)
	}
	if len(scan.Errors) != 0 {
		t.Errorf("script errors: %v", scan.Errors)
	}

	// sshd -T sample
	if !scan.SSH.Present || !slices.Contains(scan.SSH.Ports, 22) || !slices.Contains(scan.SSH.Kex, "curve25519-sha256") ||
		!slices.Contains(scan.SSH.Kex, "diffie-hellman-group14-sha1") || !slices.Contains(scan.SSH.MACs, "hmac-sha1") ||
		!slices.Contains(scan.SSH.HostKeyAlgorithms, "ssh-rsa") || !slices.Contains(scan.SSH.PubkeyAcceptedAlgorithms, "rsa-sha2-512") {
		t.Errorf("ssh part: %+v", scan.SSH)
	}
	types := map[string]int{}
	for _, k := range scan.SSH.HostKeys {
		types[k.Type] = k.Bits
		if len(k.Fingerprint) != 64 {
			t.Errorf("host key fingerprint %q", k.Fingerprint)
		}
	}
	if types["rsa"] != 2048 || types["ed25519"] != 256 {
		t.Errorf("host keys %v", types)
	}
	// openssl.cnf sample
	o := scan.OpenSSL
	if !o.Present || !o.ConfigFound || o.SecLevel == nil || *o.SecLevel != 0 {
		t.Errorf("openssl part: %+v", o)
	}
	set := map[string]string{}
	for _, s := range o.Settings {
		set[s.K] = s.V
	}
	if set["MinProtocol"] != "TLSv1" || set["CipherString"] != "DEFAULT:@SECLEVEL=0" || set["Groups"] != "" {
		t.Errorf("openssl settings %v (a commented line must not count)", set)
	}
	// TLS
	if len(scan.TLS.Endpoints) != 1 || scan.TLS.Endpoints[0].Port != port || scan.TLS.Endpoints[0].Status != "ok" {
		t.Fatalf("tls part: %+v", scan.TLS)
	}
	ep := scan.TLS.Endpoints[0]
	for _, v := range []string{"tls1.2", "tls1.3"} {
		if !slices.Contains(ep.Versions, v) {
			t.Errorf("version %s not found in %v", v, ep.Versions)
		}
	}
	dhe := false
	for _, su := range ep.Suites {
		if strings.Contains(su.Name, "_DHE_") && su.Version == "tls1.2" && strings.Contains(su.Temp, "1024 bits") {
			dhe = true
		}
	}
	if !dhe {
		t.Errorf("no DHE suite with a 1024-bit group: %+v", ep.Suites)
	}
	if len(ep.Chain) != 1 || ep.Chain[0].Alg != "rsa" || ep.Chain[0].Bits != 2048 || !strings.Contains(strings.ToLower(ep.Chain[0].SigAlg), "sha256") || len(ep.Chain[0].Fingerprint) != 64 {
		t.Errorf("certificate: %+v", ep.Chain)
	}
	if !slices.Contains(ep.Groups, "X25519") {
		t.Errorf("groups %v", ep.Groups)
	}
	if scan.TLS.Handshakes < 10 || scan.TLS.Handshakes > 800 {
		t.Errorf("handshake count %d is outside the budget", scan.TLS.Handshakes)
	}

	// The same data as the network probe records, rated by the default policy.
	p := AgentProbe("host-lab", scan.GeneratedAt, scan)
	tlsEp := endpointOf(t, p, "tls", port)
	pol := cryptopolicy.Default()
	for _, o := range tlsEp.Obs {
		if o.Category == "kex" && o.Algorithm == "dh-1024" && pol.Eval(o.Category, o.Algorithm, o.Param, o.Bits).Severity != "HIGH" {
			t.Errorf("dh-1024 must be HIGH: %+v", o)
		}
	}
	if !epHasObs(tlsEp, "kex/dh-1024/1024") || !epHasObs(tlsEp, "protocol/tls1.2/") {
		t.Errorf("observations %v", tlsEp.Obs)
	}
	if !epHasObs(endpointOf(t, p, agentProtoOpenSSL, 0), "protocol/openssl-seclevel-0/") {
		t.Error("openssl seclevel observation missing")
	}
	s := openAgentStore(t)
	if err := s.RecordCryptoProbe(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	if h, _, ok, _ := s.CryptoHostDetail(context.Background(), store.AllScope, store.CryptoOwnerHost, "host-lab"); !ok || h.Verdict != "HIGH" {
		t.Errorf("host verdict %+v", h)
	}
}

// A port that does not speak TLS is not an endpoint and is listed apart; a missing sshd and an
// unreadable ss list are reported, not hidden.
func TestAgentScriptPlainPortAndMissingParts(t *testing.T) {
	for _, b := range []string{"bash", "openssl", "timeout"} {
		if _, err := exec.LookPath(b); err != nil {
			t.Skipf("%s not installed", b)
		}
	}
	script, _ := filepath.Abs("../../lab/agent/pw-crypto-scan.sh")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			_ = c.Close()
		}
	}()
	port := l.Addr().(*net.TCPAddr).Port
	out := filepath.Join(t.TempDir(), "crypto.json")
	cmd := exec.Command("bash", script, out)
	cmd.Env = append(os.Environ(), "PW_CRYPTO_SSHD=/nonexistent/sshd", "PATH=/usr/bin:/bin", "PW_CRYPTO_PORTS="+strconv.Itoa(port), "PW_CRYPTO_NO_CERTFILES=1", "PW_CRYPTO_TIMEOUT=3")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("script: %v\n%s", err, b)
	}
	raw, _ := os.ReadFile(out)
	scan, err := inventory.ParseCrypto(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(scan.TLS.Endpoints) != 0 || !slices.Contains(scan.TLS.PlainPorts, port) || scan.SSH.Present {
		t.Errorf("plain port: %+v ssh=%v", scan.TLS, scan.SSH.Present)
	}
	p := AgentProbe("host-plain", scan.GeneratedAt, scan)
	if !strings.Contains(p.Note, strconv.Itoa(port)) {
		t.Errorf("host note %q", p.Note)
	}
	if len(p.Endpoints) != 1 || p.Endpoints[0].Protocol != agentProtoOpenSSL {
		t.Errorf("endpoints %+v", p.Endpoints)
	}
}

// Two listeners on one port with different addresses are two endpoints: both are tested, and an
// endpoint that the limit skips is named in "errors" (the host is then not fully covered).
func TestAgentScriptSamePortTwoAddresses(t *testing.T) {
	for _, b := range []string{"bash", "openssl", "timeout"} {
		if _, err := exec.LookPath(b); err != nil {
			t.Skipf("%s not installed", b)
		}
	}
	script, _ := filepath.Abs("../../lab/agent/pw-crypto-scan.sh")
	l1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l1.Close()
	port := l1.Addr().(*net.TCPAddr).Port
	l2, err := net.Listen("tcp", "127.0.0.2:"+strconv.Itoa(port))
	if err != nil {
		t.Skip("127.0.0.2 not usable: ", err)
	}
	defer l2.Close()
	for _, l := range []net.Listener{l1, l2} {
		go func(l net.Listener) {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
				_ = c.Close()
			}
		}(l)
	}
	run := func(maxPorts string) inventory.CryptoScan {
		out := filepath.Join(t.TempDir(), "crypto.json")
		cmd := exec.Command("bash", script, out)
		cmd.Env = append(os.Environ(), "PW_CRYPTO_SSHD=/nonexistent/sshd", "PATH=/usr/bin:/bin", "PW_CRYPTO_NO_CERTFILES=1", "PW_CRYPTO_TIMEOUT=3",
			"PW_CRYPTO_PORTS="+strconv.Itoa(port)+":127.0.0.1 "+strconv.Itoa(port)+":127.0.0.2", "PW_CRYPTO_MAX_PORTS="+maxPorts)
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("script: %v\n%s", err, b)
		}
		raw, _ := os.ReadFile(out)
		scan, err := inventory.ParseCrypto(string(raw))
		if err != nil {
			t.Fatal(err)
		}
		return scan
	}
	s := run("40")
	if s.TLS.PortsTotal != 2 || s.TLS.PortsTested != 2 || len(s.Errors) != 0 {
		t.Errorf("both endpoints must be tested: total=%d tested=%d errors=%v", s.TLS.PortsTotal, s.TLS.PortsTested, s.Errors)
	}
	s = run("1")
	if s.TLS.PortsTested != 1 || len(s.Errors) != 1 || !strings.Contains(s.Errors[0], "127.0.0.2:"+strconv.Itoa(port)) {
		t.Errorf("the skipped endpoint must be named in errors: tested=%d errors=%v", s.TLS.PortsTested, s.Errors)
	}
}
