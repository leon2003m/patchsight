package cryptoscan

import "testing"

func TestAgentKeyParamEdges(t *testing.T) {
	tests := []struct {
		typ, curve string
		bits       int
		alg, param string
		outBits    int
	}{
		{"RSA", "", 2048, "rsa", "2048", 2048},
		{"dsa", "", 1024, "dsa", "1024", 1024},
		{"ecdsa", "prime256v1", 256, "ecdsa", "P-256", 256},
		{"ECDSA", "secp384r1", 384, "ecdsa", "P-384", 384},
		{"ecdsa", "", 521, "ecdsa", "P-521", 521},
		{"ecdsa", "", 0, "ecdsa", "", 0},
		{"ecdsa", "brainpoolP256r1", 256, "ecdsa", "brainpoolP256r1", 256},
		{"ed25519", "", 0, "ed25519", "", 256},
		{"ed448", "", 456, "ed448", "", 456},
		{"", "", 0, "unknown", "", 0},
		{"ssh rsa", "", 10, "unknown", "", 10},
		{"Foo", "", 7, "foo", "", 7},
	}
	for _, tc := range tests {
		a, p, b := agentKeyParam(tc.typ, tc.curve, tc.bits)
		if a != tc.alg || p != tc.param || b != tc.outBits {
			t.Errorf("agentKeyParam(%q,%q,%d) = %q %q %d", tc.typ, tc.curve, tc.bits, a, p, b)
		}
	}
}

func TestCurveAndProtoNames(t *testing.T) {
	for in, want := range map[string]string{"P-256": "P-256", "PRIME256V1": "P-256", "secp256r1": "P-256", "secp384r1": "P-384", "p-521": "P-521", "x25519": "x25519"} {
		if got := normCurve(in); got != want {
			t.Errorf("normCurve(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{"prime256v1": "p256", "P-384": "p384", "secp521r1": "p521", "brainpool-P256": "brainpoolp256", "": ""} {
		if got := curveAlg(in); got != want {
			t.Errorf("curveAlg(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{"SSLv3": "ssl3.0", " TLSv1 ": "tls1.0", "tlsv1.0": "tls1.0", "TLSv1.1": "tls1.1", "TLSv1.2": "tls1.2", "tlsv1.3": "tls1.3", "TLSv1.4": "", "": "", "DTLSv1": ""} {
		if got := sslProtoName(in); got != want {
			t.Errorf("sslProtoName(%q) = %q, want %q", in, got, want)
		}
	}
}
