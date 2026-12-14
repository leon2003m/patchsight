package cryptoscan

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"patchsight/internal/cryptopolicy"
	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// This file turns the crypto item of a host (Zabbix item patchsight.crypto.host, docs/ZABBIX-KEYS.md) into
// the same observation records as the network probe: same categories, algorithm names and params,
// so the policy, the re-rating, the verdicts and the UI treat both alike. The host measured them
// from inside, with its own openssl and sshd -T, so it also sees what the Go probe cannot test
// (finite-field DHE, ffdhe groups) and ports PatchSight cannot reach.

// Endpoint addresses of agent endpoints that are not a network address. The wildcard "*" is a port
// that listens on every address of the host.
const (
	agentAddrAny    = "*"
	agentAddrFile   = "file"
	agentAddrSystem = "system"
	agentAddrScan   = "scan"

	agentProtoCertFile = "certfile"
	agentProtoOpenSSL  = "openssl-config"
	agentProtoScan     = "agent-scan"
)

var (
	reTempKey = regexp.MustCompile(`^([A-Za-z0-9_-]+)(?:, ([A-Za-z0-9_.-]+))?, ([0-9]+) bits$`)
	reOSSLVer = regexp.MustCompile(`^OpenSSL ([0-9]+)\.([0-9]+)`)
)

// AgentProbe builds the store record of one host from its crypto item. at is the time the host
// made the scan. The result is never "clean by absence": a part the host could not read (an entry in
// the item's errors, a port that answered but could not be read, no openssl) is an endpoint with
// status "error", which makes the host UNKNOWN at least.
func AgentProbe(host string, at time.Time, s inventory.CryptoScan) store.CryptoProbeIn {
	p := store.CryptoProbeIn{Source: store.CryptoSourceAgent, OwnerKind: store.CryptoOwnerHost, Owner: host, At: at, Probed: s.TLS.PortsTested}
	p.Endpoints = append(p.Endpoints, agentSSH(s)...)
	for _, t := range s.TLS.Endpoints {
		p.Endpoints = append(p.Endpoints, agentTLS(s, t))
	}
	for _, f := range s.CertFiles {
		var set obsSet
		set.addAll(agentCertObs([]inventory.CryptoCert{f.Cert}, "file"))
		path := shortText(f.Path, 200)
		p.Endpoints = append(p.Endpoints, store.CryptoEndpointIn{IP: agentAddrFile, Port: 0, Protocol: agentProtoCertFile, SNI: path,
			Status: store.CryptoStatusOK, Obs: set.list, Notes: "certificate file on the host"})
	}
	p.Endpoints = append(p.Endpoints, agentOpenSSL(s))
	if len(s.Errors) > 0 {
		p.Endpoints = append(p.Endpoints, store.CryptoEndpointIn{IP: agentAddrScan, Port: 0, Protocol: agentProtoScan,
			Status: store.CryptoStatusError, Error: shortText(strings.Join(s.Errors, "; "), 400)})
	}
	if len(s.TLS.PlainPorts) > 0 {
		var ports []string
		for i, port := range s.TLS.PlainPorts {
			if i >= 20 {
				ports = append(ports, "...")
				break
			}
			ports = append(ports, strconv.Itoa(port))
		}
		p.Note = "listening ports without TLS: " + strings.Join(ports, ", ")
	}
	return p
}

func shortText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// agentSSH builds the SSH endpoints from the sshd -T settings. An sshd that was found but gave no
// algorithm list is an error endpoint (UNKNOWN), never an empty clean one.
func agentSSH(s inventory.CryptoScan) []store.CryptoEndpointIn {
	ssh := s.SSH
	if !ssh.Present {
		return nil
	}
	ports := ssh.Ports
	if len(ports) == 0 {
		ports = []int{22}
	}
	var out []store.CryptoEndpointIn
	if len(ssh.Kex) == 0 && len(ssh.Ciphers) == 0 && len(ssh.MACs) == 0 {
		for _, port := range ports {
			out = append(out, store.CryptoEndpointIn{IP: agentAddrAny, Port: port, Protocol: "ssh", Status: store.CryptoStatusError,
				Error: "sshd -T gave no algorithm lists"})
		}
		return out
	}
	var set obsSet
	set.add(obs(cryptopolicy.CatProtocol, "ssh2", "", 0, "", "sshd -T"))
	for _, k := range ssh.Kex {
		if o, ok := sshKexObs(k); ok {
			set.add(o)
		}
	}
	for _, a := range ssh.HostKeyAlgorithms {
		set.add(obs(cryptopolicy.CatSignature, sshSigAlg(a), "", 0, "", a))
	}
	for _, a := range ssh.PubkeyAcceptedAlgorithms {
		set.add(obs(cryptopolicy.CatSignature, sshSigAlg(a), "", 0, "", a))
	}
	for _, c := range ssh.Ciphers {
		set.add(sshCipherObs(c))
	}
	for _, m := range ssh.MACs {
		set.add(sshMACObs(m))
	}
	notes := []string{"effective settings from sshd -T, read on the host"}
	for _, k := range ssh.HostKeys {
		alg, param, bits := agentKeyParam(k.Type, "", k.Bits)
		set.add(obs(cryptopolicy.CatPubkey, alg, param, bits, k.Fingerprint, jsonOf(map[string]string{"role": "hostkey", "type": k.Type})))
	}
	if len(ssh.HostKeys) == 0 {
		notes = append(notes, "host keys not read (type and size unknown)")
	}
	for _, a := range ssh.HostKeyAlgorithms {
		if sshSigAlg(a) == "ssh-dss" && !hasHostKey(ssh.HostKeys, "dsa") {
			set.add(obs(cryptopolicy.CatPubkey, "dsa", "", 0, "", jsonOf(map[string]string{"role": "hostkey", "note": "offered; key not read"})))
			break
		}
	}
	for _, port := range ports {
		eps := set.list
		o := append(append([]store.CryptoObsIn(nil), eps...), obs(cryptopolicy.CatPort, "tcp/"+strconv.Itoa(port), "ssh", 0, "", ""))
		out = append(out, store.CryptoEndpointIn{IP: agentAddrAny, Port: port, Protocol: "ssh", Status: store.CryptoStatusOK, Obs: o, Notes: strings.Join(notes, "; ")})
	}
	return out
}

func hasHostKey(l []inventory.CryptoHostKey, typ string) bool {
	for _, k := range l {
		if strings.EqualFold(k.Type, typ) {
			return true
		}
	}
	return false
}

// agentKeyParam normalizes a key type and size the way pubkeyOf does for the network probe.
func agentKeyParam(typ, curve string, bits int) (alg, param string, outBits int) {
	switch strings.ToLower(typ) {
	case "rsa":
		return "rsa", strconv.Itoa(bits), bits
	case "dsa":
		return "dsa", strconv.Itoa(bits), bits
	case "ecdsa":
		if c := normCurve(curve); c != "" {
			return "ecdsa", c, bits
		}
		if bits > 0 {
			return "ecdsa", "P-" + strconv.Itoa(bits), bits
		}
		return "ecdsa", "", bits
	case "ed25519":
		return "ed25519", "", 256
	case "ed448":
		return "ed448", "", bits
	}
	t := strings.ToLower(typ)
	if t == "" || strings.ContainsAny(t, " \t\r\n") {
		t = "unknown"
	}
	return t, "", bits
}

// normCurve gives the NIST name of an elliptic curve (OpenSSL says prime256v1 or secp384r1).
func normCurve(c string) string {
	switch strings.ToLower(c) {
	case "p-256", "prime256v1", "secp256r1":
		return "P-256"
	case "p-384", "secp384r1":
		return "P-384"
	case "p-521", "secp521r1":
		return "P-521"
	}
	return c
}

// agentTLS builds the endpoint of one listening port.
func agentTLS(s inventory.CryptoScan, t inventory.CryptoTLSPort) store.CryptoEndpointIn {
	proto := "tls"
	if t.StartTLS != "" {
		proto = "starttls-" + t.StartTLS
	}
	ep := store.CryptoEndpointIn{IP: agentAddr(t.Addr), Port: t.Port, Protocol: proto}
	if t.Status != "ok" {
		ep.Status = store.CryptoStatusError
		ep.Error = "no TLS handshake on the host: " + shortText(t.Reason, 200)
		return ep
	}
	var set obsSet
	for _, v := range t.Versions {
		set.add(obs(cryptopolicy.CatProtocol, v, "", 0, "", ""))
	}
	for _, su := range t.Suites {
		for _, o := range tlsSuiteObs(su.Name) {
			// DHE and ECDHE are recorded from the temporary key below (with the group size).
			if o.Category == cryptopolicy.CatKex && o.Algorithm != "rsa-static" && !strings.Contains(o.Algorithm, "anon") {
				continue
			}
			set.add(o)
		}
		if su.Version != "tls1.3" && su.Temp != "" {
			if o, ok := agentTempKey(su.Temp, su.Name); ok {
				set.add(o)
			}
		}
	}
	for _, g := range t.Groups {
		set.add(agentGroupObs(g))
	}
	set.addAll(agentCertObs(t.Chain, "chain"))
	set.add(obs(cryptopolicy.CatPort, "tcp/"+strconv.Itoa(t.Port), proto, 0, "", ""))
	notes := append([]string(nil), t.Notes[:min(len(t.Notes), 16)]...)
	notes = append(notes, "tested on the host with its own openssl; no server name sent")
	notes = append(notes, agentNotes(s)...)
	if len(t.Chain) == 0 {
		notes = append(notes, "certificate not read")
	}
	ep.Status = store.CryptoStatusOK
	ep.Obs = set.list
	ep.Notes = shortText(strings.Join(notes, "; "), 900)
	return ep
}

func agentAddr(a string) string {
	if a == "" || a == "*" {
		return agentAddrAny
	}
	return shortText(a, 64)
}

// maxSANs is how many subject alternative names a stored certificate keeps (network and agent).
const maxSANs = inventory.MaxCryptoSANs

const agentNotesMax = 16

// agentNotes lists what the host openssl could not test (never shown as clean).
func agentNotes(s inventory.CryptoScan) []string {
	var n []string
	for i, v := range s.TLS.UntestedVersions {
		if i >= agentNotesMax {
			break
		}
		n = append(n, shortText(v, 64)+" not testable with the host openssl")
	}
	m := reOSSLVer.FindStringSubmatch(s.OpenSSL.Version)
	if m == nil {
		return append(n, "host openssl version unknown: post-quantum and ffdhe groups not tested")
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	switch {
	case major < 3:
		n = append(n, "post-quantum and ffdhe groups not tested (host openssl older than 3.0)")
	case major == 3 && minor < 5:
		n = append(n, "post-quantum groups not tested (host openssl older than 3.5)")
	}
	return n
}

// agentTempKey turns the "Server Temp Key" text of openssl into a kex observation.
func agentTempKey(t, suite string) (store.CryptoObsIn, bool) {
	m := reTempKey.FindStringSubmatch(strings.TrimSpace(t))
	if m == nil {
		return store.CryptoObsIn{}, false
	}
	typ, curve := strings.ToUpper(m[1]), m[2]
	bits, _ := strconv.Atoi(m[3])
	switch {
	case typ == "DH":
		return obs(cryptopolicy.CatKex, fmt.Sprintf("dh-%d", bits), strconv.Itoa(bits), bits, "", suite), true
	case strings.HasPrefix(typ, "FFDHE"):
		return obs(cryptopolicy.CatKex, fmt.Sprintf("dh-%d", bits), strconv.Itoa(bits), bits, "", typ), true
	case typ == "ECDH":
		return obs(cryptopolicy.CatKex, "ecdhe-"+curveAlg(curve), "", 0, "", suite), true
	case typ == "X25519" || typ == "X448":
		return obs(cryptopolicy.CatKex, "ecdhe-"+strings.ToLower(typ), "", 0, "", suite), true
	}
	return obs(cryptopolicy.CatKex, "group-"+strings.ToLower(m[1]), "", 0, "", t), true
}

// curveAlg is the short name used in "ecdhe-p256".
func curveAlg(c string) string {
	switch normCurve(c) {
	case "P-256":
		return "p256"
	case "P-384":
		return "p384"
	case "P-521":
		return "p521"
	}
	return strings.ToLower(strings.ReplaceAll(c, "-", ""))
}

// agentGroupObs turns a TLS group name (OpenSSL spelling) into a kex observation, the same names
// groupObs gives the groups of the network probe.
func agentGroupObs(g string) store.CryptoObsIn {
	n := strings.ToLower(g)
	switch {
	case n == "x25519":
		return obs(cryptopolicy.CatKex, "ecdhe-x25519", "", 0, "", g)
	case n == "x448":
		return obs(cryptopolicy.CatKex, "ecdhe-x448", "", 0, "", g)
	case n == "p-256" || n == "prime256v1" || n == "secp256r1":
		return obs(cryptopolicy.CatKex, "ecdhe-p256", "", 0, "", g)
	case n == "p-384" || n == "secp384r1":
		return obs(cryptopolicy.CatKex, "ecdhe-p384", "", 0, "", g)
	case n == "p-521" || n == "secp521r1":
		return obs(cryptopolicy.CatKex, "ecdhe-p521", "", 0, "", g)
	case n == "x25519mlkem768":
		return obs(cryptopolicy.CatKex, "x25519-mlkem768-hybrid", "", 0, "", g)
	case n == "secp256r1mlkem768":
		return obs(cryptopolicy.CatKex, "p256-mlkem768-hybrid", "", 0, "", g)
	case n == "secp384r1mlkem1024":
		return obs(cryptopolicy.CatKex, "p384-mlkem1024-hybrid", "", 0, "", g)
	case strings.HasPrefix(n, "ffdhe"):
		if bits, err := strconv.Atoi(strings.TrimPrefix(n, "ffdhe")); err == nil && bits > 0 {
			return obs(cryptopolicy.CatKex, fmt.Sprintf("dh-%d", bits), strconv.Itoa(bits), bits, "", g)
		}
	case strings.Contains(n, "mlkem"):
		return obs(cryptopolicy.CatKex, "group-"+n+"-hybrid", "", 0, "", g)
	}
	return obs(cryptopolicy.CatKex, "group-"+n, "", 0, "", g)
}

// agentCertObs turns certificates of the host into pubkey and signature observations: the same rules
// as certObs for the chain of the network probe (a self-signed root's own signature does not count).
func agentCertObs(chain []inventory.CryptoCert, role string) []store.CryptoObsIn {
	var out []store.CryptoObsIn
	for i, c := range chain {
		r := role
		if role == "chain" {
			r = "chain"
			if i == 0 {
				r = "leaf"
			}
		}
		alg, param, bits := agentKeyParam(c.Alg, c.Curve, c.Bits)
		d := certDetails{Role: r, SubjectCN: c.Subject, IssuerCN: c.Issuer, SANs: c.SANs[:min(len(c.SANs), maxSANs)], NotAfter: c.NotAfter, SigAlg: c.SigAlg}
		if alg == "ecdsa" {
			d.Curve = param
		}
		out = append(out, obs(cryptopolicy.CatPubkey, alg, param, bits, c.Fingerprint, jsonOf(d)))
		selfSigned := c.Subject != "" && c.Subject == c.Issuer
		if i == 0 || !selfSigned || role != "chain" {
			sig := strings.ToLower(strings.TrimSpace(c.SigAlg))
			if sig == "" {
				sig = "unknown-signature"
			}
			out = append(out, obs(cryptopolicy.CatSignature, sig, "", 0, c.Fingerprint, jsonOf(d)))
		}
	}
	return out
}

// agentOpenSSL builds the endpoint for the system openssl settings. The minimum protocol and the
// security level of openssl.cnf apply to every program that uses the system library: MinProtocol =
// TLSv1 means tls1.0 is accepted, so it gets the protocol rating of tls1.0.
func agentOpenSSL(s inventory.CryptoScan) store.CryptoEndpointIn {
	o := s.OpenSSL
	ep := store.CryptoEndpointIn{IP: agentAddrSystem, Port: 0, Protocol: agentProtoOpenSSL}
	if !o.Present {
		ep.Status = store.CryptoStatusError
		ep.Error = "openssl not found on the host: TLS could not be tested"
		return ep
	}
	var set obsSet
	var notes []string
	var kv []string
	for _, st := range o.Settings {
		kv = append(kv, st.K+"="+st.V)
		if st.K == "MinProtocol" {
			if v := sslProtoName(st.V); v != "" {
				set.add(obs(cryptopolicy.CatProtocol, v, "", 0, "", "openssl.cnf MinProtocol="+st.V))
			}
		}
	}
	if o.SecLevel != nil && *o.SecLevel >= 0 && *o.SecLevel <= 9 {
		set.add(obs(cryptopolicy.CatProtocol, "openssl-seclevel-"+strconv.Itoa(*o.SecLevel), "", 0, "", "CipherString @SECLEVEL"))
	}
	set.add(obs(cryptopolicy.CatPort, "openssl.cnf", "config", 0, "", jsonOf(map[string]string{"settings": shortText(strings.Join(kv, "; "), 400), "crypto_policy": o.CryptoPolicy})))
	if !o.ConfigFound {
		notes = append(notes, "openssl.cnf not found: library defaults apply")
	}
	if len(kv) > 0 {
		notes = append(notes, "openssl.cnf: "+strings.Join(kv, "; "))
	}
	if o.CryptoPolicy != "" {
		notes = append(notes, "crypto-policies: "+o.CryptoPolicy)
	}
	notes = append(notes, "settings of the system openssl: "+shortText(o.Version, 60))
	ep.Status = store.CryptoStatusOK
	ep.Obs = set.list
	ep.Notes = shortText(strings.Join(notes, "; "), 900)
	return ep
}

// sslProtoName maps an openssl.cnf protocol name to the normalized protocol name ("" = not a TLS/SSL version).
func sslProtoName(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "sslv3":
		return "ssl3.0"
	case "tlsv1", "tlsv1.0":
		return "tls1.0"
	case "tlsv1.1":
		return "tls1.1"
	case "tlsv1.2":
		return "tls1.2"
	case "tlsv1.3":
		return "tls1.3"
	}
	return ""
}
