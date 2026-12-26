package cryptoscan

import (
	"crypto/tls"
	"fmt"
	"strconv"
	"strings"

	"patchsight/internal/cryptopolicy"
	"patchsight/internal/store"
)

// obs is the shorthand for one normalized observation.
func obs(cat, alg, param string, bits int, fp, details string) store.CryptoObsIn {
	return store.CryptoObsIn{Category: cat, Algorithm: strings.ToLower(alg), Param: param, Bits: bits, Fingerprint: fp, Details: details}
}

// obsSet collects observations without duplicates.
type obsSet struct {
	seen map[string]bool
	list []store.CryptoObsIn
}

func (s *obsSet) add(o store.CryptoObsIn) {
	k := o.Category + "\x00" + o.Algorithm + "\x00" + o.Param + "\x00" + o.Fingerprint
	if s.seen == nil {
		s.seen = map[string]bool{}
	}
	if s.seen[k] {
		return
	}
	s.seen[k] = true
	s.list = append(s.list, o)
}

func (s *obsSet) addAll(l []store.CryptoObsIn) {
	for _, o := range l {
		s.add(o)
	}
}

// tlsVersionName is the normalized protocol name.
func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "tls1.0"
	case tls.VersionTLS11:
		return "tls1.1"
	case tls.VersionTLS12:
		return "tls1.2"
	case tls.VersionTLS13:
		return "tls1.3"
	case 0x0300:
		return "ssl3.0"
	}
	return fmt.Sprintf("tls-0x%04x", v)
}

// tlsSuiteObs turns a cipher suite name into cipher, mac and (for static RSA) kex observations.
// The ECDHE group is not part of the suite: it is recorded from the group enumeration.
func tlsSuiteObs(name string) []store.CryptoObsIn {
	n := strings.TrimPrefix(name, "TLS_")
	kex, rest, hasWith := strings.Cut(n, "_WITH_")
	if !hasWith {
		kex, rest = "", n // TLS 1.3 suite
	}
	var out []store.CryptoObsIn
	switch {
	case kex == "RSA":
		out = append(out, obs(cryptopolicy.CatKex, "rsa-static", "", 0, "", name))
	case strings.HasPrefix(kex, "DHE"), strings.Contains(kex, "DH_anon"), strings.Contains(kex, "ECDH_anon"):
		out = append(out, obs(cryptopolicy.CatKex, strings.ToLower(strings.ReplaceAll(kex, "_", "-")), "", 0, "", name))
	}
	var cipher string
	mac := ""
	switch {
	case strings.Contains(rest, "CHACHA20"):
		cipher = "chacha20"
	case strings.Contains(rest, "3DES"):
		cipher, mac = "3des", macOf(rest)
	case strings.Contains(rest, "RC4"):
		cipher, mac = "rc4", macOf(rest)
	case strings.Contains(rest, "DES_CBC"):
		cipher, mac = "des", macOf(rest)
	case strings.HasPrefix(rest, "NULL"):
		cipher, mac = "null", macOf(rest)
	case strings.HasPrefix(rest, "AES_128_GCM"):
		cipher = "aes128-gcm"
	case strings.HasPrefix(rest, "AES_256_GCM"):
		cipher = "aes256-gcm"
	case strings.HasPrefix(rest, "AES_128_CBC"):
		cipher, mac = "aes128-cbc", macOf(rest)
	case strings.HasPrefix(rest, "AES_256_CBC"):
		cipher, mac = "aes256-cbc", macOf(rest)
	default:
		cipher = strings.ToLower(strings.ReplaceAll(rest, "_", "-"))
	}
	if cipher != "" {
		out = append(out, obs(cryptopolicy.CatCipher, cipher, "", 0, "", name))
	}
	if mac != "" {
		out = append(out, obs(cryptopolicy.CatMAC, mac, "", 0, "", name))
	}
	return out
}

// macOf is the HMAC of a TLS 1.2 suite tail: ..._SHA is HMAC-SHA-1.
func macOf(rest string) string {
	switch {
	case strings.HasSuffix(rest, "_SHA256"):
		return "hmac-sha256"
	case strings.HasSuffix(rest, "_SHA384"):
		return "hmac-sha384"
	case strings.HasSuffix(rest, "_SHA"):
		return "hmac-sha1"
	case strings.HasSuffix(rest, "_MD5"):
		return "hmac-md5"
	}
	return ""
}

// groupObs turns a TLS key exchange group into a kex observation.
func groupObs(id tls.CurveID) store.CryptoObsIn {
	var alg string
	switch id {
	case tls.X25519:
		alg = "ecdhe-x25519"
	case tls.CurveP256:
		alg = "ecdhe-p256"
	case tls.CurveP384:
		alg = "ecdhe-p384"
	case tls.CurveP521:
		alg = "ecdhe-p521"
	case tls.X25519MLKEM768:
		alg = "x25519-mlkem768-hybrid"
	case tls.SecP256r1MLKEM768:
		alg = "p256-mlkem768-hybrid"
	case tls.SecP384r1MLKEM1024:
		alg = "p384-mlkem1024-hybrid"
	default:
		alg = "group-" + strings.ToLower(id.String())
	}
	return obs(cryptopolicy.CatKex, alg, "", 0, "", id.String())
}

// sshKexObs normalizes one SSH key exchange name. ok=false: a pseudo name without meaning here.
func sshKexObs(name string) (store.CryptoObsIn, bool) {
	n := strings.ToLower(name)
	switch {
	case n == "ext-info-s" || n == "ext-info-c" || strings.HasPrefix(n, "kex-strict-"):
		return store.CryptoObsIn{}, false
	case strings.HasPrefix(n, "curve25519-sha256"):
		return obs(cryptopolicy.CatKex, "ecdhe-x25519", "", 0, "", name), true
	case strings.HasPrefix(n, "ecdh-sha2-nistp"):
		return obs(cryptopolicy.CatKex, "ecdhe-p"+strings.TrimPrefix(strings.SplitN(n, "@", 2)[0], "ecdh-sha2-nistp"), "", 0, "", name), true
	case strings.HasPrefix(n, "sntrup761x25519"):
		return obs(cryptopolicy.CatKex, "x25519-sntrup761-hybrid", "", 0, "", name), true
	case strings.HasPrefix(n, "mlkem768x25519"):
		return obs(cryptopolicy.CatKex, "x25519-mlkem768-hybrid", "", 0, "", name), true
	case strings.HasPrefix(n, "mlkem768nistp256"):
		return obs(cryptopolicy.CatKex, "p256-mlkem768-hybrid", "", 0, "", name), true
	case strings.HasPrefix(n, "mlkem1024nistp384"):
		return obs(cryptopolicy.CatKex, "p384-mlkem1024-hybrid", "", 0, "", name), true
	case strings.HasPrefix(n, "diffie-hellman-group-exchange"):
		return obs(cryptopolicy.CatKex, "dh-exchange", "", 0, "", name), true
	case strings.HasPrefix(n, "diffie-hellman-group"):
		g := strings.TrimPrefix(n, "diffie-hellman-group")
		g = g[:strings.IndexAny(g+"-", "-")]
		bits := map[string]int{"1": 1024, "14": 2048, "15": 3072, "16": 4096, "17": 6144, "18": 8192}[g]
		if bits == 0 {
			return obs(cryptopolicy.CatKex, "dh-group"+g, "", 0, "", name), true
		}
		return obs(cryptopolicy.CatKex, fmt.Sprintf("dh-%d", bits), strconv.Itoa(bits), bits, "", name), true
	case strings.HasPrefix(n, "rsa1024"):
		return obs(cryptopolicy.CatKex, "rsa-kex", "1024", 1024, "", name), true
	case strings.HasPrefix(n, "rsa2048"):
		return obs(cryptopolicy.CatKex, "rsa-kex", "2048", 2048, "", name), true
	}
	return obs(cryptopolicy.CatKex, "kex-"+n, "", 0, "", name), true
}

// sshSigAlg strips the certificate suffix of a host key algorithm name.
func sshSigAlg(name string) string {
	n := strings.ToLower(name)
	n = strings.SplitN(n, "@", 2)[0]
	return strings.TrimSuffix(n, "-cert-v01")
}

// sshCipherObs normalizes an SSH cipher name.
func sshCipherObs(name string) store.CryptoObsIn {
	n := strings.SplitN(strings.ToLower(name), "@", 2)[0]
	switch {
	case n == "none":
		n = "null"
	case strings.HasPrefix(n, "arcfour"):
		n = "rc4"
	case n == "3des-cbc":
		n = "3des"
	case n == "des-cbc":
		n = "des"
	case strings.HasPrefix(n, "chacha20"):
		n = "chacha20"
	case strings.HasPrefix(n, "aes128-gcm"):
		n = "aes128-gcm"
	case strings.HasPrefix(n, "aes256-gcm"):
		n = "aes256-gcm"
	}
	return obs(cryptopolicy.CatCipher, n, "", 0, "", name)
}

// sshMACObs normalizes an SSH MAC name (the -etm variant is the same algorithm).
func sshMACObs(name string) store.CryptoObsIn {
	n := strings.SplitN(strings.ToLower(name), "@", 2)[0]
	n = strings.TrimSuffix(n, "-etm")
	return obs(cryptopolicy.CatMAC, n, "", 0, "", name)
}
