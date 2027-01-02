package images

import (
	"strings"
	"testing"
	"unicode/utf8"
)

const (
	hex1 = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	hex2 = "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
)

func TestClassify(t *testing.T) {
	p, err := NewPolicy([]string{"harbor.example:443", "registry:5000", "docker.io"})
	if err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("a", 300)
	tests := []struct {
		name, ref, digest, want, reason string
	}{
		{"plain", "harbor.example:443/proj/app:1.0", hex1, "harbor.example:443/proj/app@" + hex1, ""},
		{"tag stripped, only digest used", "registry:5000/demo:latest", hex1, "registry:5000/demo@" + hex1, ""},
		{"no tag", "registry:5000/demo", hex1, "registry:5000/demo@" + hex1, ""},
		{"ref digest matches", "registry:5000/demo:1@" + hex1, hex1, "registry:5000/demo@" + hex1, ""},
		{"ref digest mismatch", "registry:5000/demo@" + hex2, hex1, "", ReasonMismatch},
		{"docker hub implicit", "nginx:1.27", hex1, "docker.io/library/nginx@" + hex1, ""},
		{"docker hub user repo", "someone/app", hex1, "docker.io/someone/app@" + hex1, ""},
		{"locally built", "myapp:dev", "", "", ReasonNoDigest},
		{"other registry", "evil.example/proj/app:1", hex1, "", ReasonForeign},
		{"other registry with port", "harbor.example:444/proj/app", hex1, "", ReasonForeign},
		{"registry suffix trick", "harbor.example:443.evil.com/app", hex1, "", ReasonBadRef},
		{"userinfo in registry", "harbor.example:443@evil.example/app", hex1, "", ReasonBadRef},
		{"traversal", "registry:5000/../../etc/passwd", hex1, "", ReasonBadRef},
		{"dot component", "registry:5000/./app", hex1, "", ReasonBadRef},
		{"empty component", "registry:5000//app", hex1, "", ReasonBadRef},
		{"uppercase repo", "registry:5000/Demo", hex1, "", ReasonBadRef},
		{"uppercase registry", "Registry:5000/demo", hex1, "", ReasonBadRef},
		{"uppercase digest", "registry:5000/demo", strings.ToUpper(hex1), "", ReasonBadRef},
		{"uppercase hex digits", "registry:5000/demo", "sha256:" + strings.Repeat("A", 64), "", ReasonBadRef},
		{"short digest", "registry:5000/demo", "sha256:abc", "", ReasonBadRef},
		{"sha512 digest", "registry:5000/demo", "sha512:" + strings.Repeat("a", 128), "", ReasonBadRef},
		{"digest with newline", "registry:5000/demo", hex1 + "\n--insecure", "", ReasonBadRef},
		{"option injection", "--insecure", hex1, "", ReasonBadRef},
		{"leading dash repo", "registry:5000/-x", hex1, "", ReasonBadRef},
		{"space", "registry:5000/de mo", hex1, "", ReasonBadRef},
		{"overlong ref", "registry:5000/" + long, hex1, "", ReasonBadRef},
		{"overlong tag", "registry:5000/demo:" + strings.Repeat("t", 129), hex1, "", ReasonBadRef},
		{"bad tag", "registry:5000/demo:a/b", hex1, "", ReasonBadRef},
		{"empty ref", "", hex1, "", ReasonBadRef},
		{"scheme", "https://registry:5000/demo", hex1, "", ReasonBadRef},
		{"too many parts", "registry:5000/" + strings.Repeat("a/", 11) + "a", hex1, "", ReasonBadRef},
		{"unicode", "registry:5000/dém", hex1, "", ReasonBadRef},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, reason := p.Classify(tc.ref, tc.digest)
			if got != tc.want || reason != tc.reason {
				t.Errorf("Classify(%q, %q) = %q, %q; want %q, %q", tc.ref, tc.digest, got, reason, tc.want, tc.reason)
			}
		})
	}
}

func TestPolicyOff(t *testing.T) {
	var nilP *Policy
	empty, _ := NewPolicy(nil)
	for _, p := range []*Policy{nilP, empty, {}} {
		if p.Enabled() {
			t.Error("policy without registries must be disabled")
		}
		if ref, reason := p.Classify("registry:5000/demo", hex1); ref != "" || reason != ReasonOff {
			t.Errorf("off policy: %q %q", ref, reason)
		}
	}
}

func TestNewPolicyValidation(t *testing.T) {
	for _, bad := range []string{"", "Harbor.example", "harbor.example/", "https://harbor.example", "harbor example",
		"harbor.example:", "harbor.example:123456", "-harbor", "user@harbor.example", strings.Repeat("a", 300)} {
		if _, err := NewPolicy([]string{bad}); err == nil {
			t.Errorf("NewPolicy accepted %q", bad)
		}
	}
	if _, err := NewPolicy([]string{"harbor.example:443", "localhost:5000", "docker.io"}); err != nil {
		t.Error(err)
	}
}

// FuzzClassify: whatever the input, a returned reference is exactly
// allowedRegistry/valid-path@valid-digest, with nothing else in it.
func FuzzClassify(f *testing.F) {
	for _, s := range []string{"registry:5000/demo:1", "nginx", "a/b/c@" + hex1, "../x", "registry:5000/a b", ""} {
		f.Add(s, hex1)
	}
	p, _ := NewPolicy([]string{"registry:5000", "docker.io"})
	f.Fuzz(func(t *testing.T, ref, digest string) {
		got, reason := p.Classify(ref, digest)
		if (got == "") == (reason == "") {
			t.Fatalf("exactly one of ref/reason must be set: %q %q", got, reason)
		}
		if got == "" {
			return
		}
		if !utf8.ValidString(got) || len(got) > 600 {
			t.Fatalf("bad result %q", got)
		}
		at := strings.LastIndexByte(got, '@')
		if at < 0 || got[at+1:] != digest || !ValidDigest(digest) {
			t.Fatalf("result %q lacks the input digest", got)
		}
		slash := strings.IndexByte(got, '/')
		if !p.allowed[got[:slash]] {
			t.Fatalf("registry of %q not allowed", got)
		}
		for _, c := range strings.Split(got[slash+1:at], "/") {
			if !reRepoPart.MatchString(c) {
				t.Fatalf("bad path component %q in %q", c, got)
			}
		}
	})
}

func TestProxyMapping(t *testing.T) {
	p, err := NewPolicyProxies([]string{"harbor.example:443"}, map[string]string{
		"ghcr.io":   "harbor.example:443/ghcr-proxy",
		"docker.io": "harbor.example:443/dockerhub-proxy",
	})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct{ name, ref, digest, want, reason, prefix string }{
		{"ghcr", "ghcr.io/mailcow/dovecot-mailcow:2.3", hex1, "harbor.example:443/ghcr-proxy/mailcow/dovecot-mailcow@" + hex1, "", "harbor.example:443/ghcr-proxy"},
		{"docker hub short name", "nginx:1.27", hex1, "harbor.example:443/dockerhub-proxy/library/nginx@" + hex1, "", "harbor.example:443/dockerhub-proxy"},
		{"docker hub user repo", "docker.io/someone/app", hex1, "harbor.example:443/dockerhub-proxy/someone/app@" + hex1, "", "harbor.example:443/dockerhub-proxy"},
		{"own registry unchanged", "harbor.example:443/proj/app:1", hex1, "harbor.example:443/proj/app@" + hex1, "", ""},
		{"no digest is never scanned by tag", "ghcr.io/mailcow/x:1", "", "", ReasonNoDigest, ""},
		{"digest mismatch", "ghcr.io/mailcow/x@" + hex2, hex1, "", ReasonMismatch, ""},
		{"unproxied registry", "quay.io/a/b", hex1, "", ReasonForeign, ""},
	}
	for _, tc := range tests {
		got, reason := p.Classify(tc.ref, tc.digest)
		if got != tc.want || reason != tc.reason {
			t.Errorf("%s: got %q,%q want %q,%q", tc.name, got, reason, tc.want, tc.reason)
		}
		if got != "" {
			if !ValidScanRef(got) {
				t.Errorf("%s: %q is not a valid scan ref", tc.name, got)
			}
			if pp := ProxyPrefix(tc.ref, got); pp != tc.prefix {
				t.Errorf("%s: ProxyPrefix %q want %q", tc.name, pp, tc.prefix)
			}
		}
	}
}

func TestProxyValidation(t *testing.T) {
	reg := []string{"harbor.example:443"}
	bad := []map[string]string{
		{"ghcr.io": "other.example/ghcr"},
		{"ghcr.io": "harbor.example:443"},
		{"ghcr.io": "harbor.example:443/Bad"},
		{"ghcr.io": "harbor.example:443/a/../b"},
		{"ghcr.io": "https://harbor.example:443/a"},
		{"GHCR.io": "harbor.example:443/a"},
		{"ghcr.io": "harbor.example:443/a@sha256:x"},
	}
	for _, m := range bad {
		if _, err := NewPolicyProxies(reg, m); err == nil {
			t.Errorf("%v accepted", m)
		}
	}
	if _, err := NewPolicyProxies(reg, nil); err != nil {
		t.Error(err)
	}
}

// A container without a registry digest is not covered: the reason must say why in plain words
// (the image is not in a registry) and keep the old start, which other tests and filters use.
func TestReasonNoDigestWording(t *testing.T) {
	for _, s := range []string{"no registry digest", "not in a registry", "not scanned"} {
		if !strings.Contains(ReasonNoDigest, s) {
			t.Errorf("ReasonNoDigest %q does not contain %q", ReasonNoDigest, s)
		}
	}
}
