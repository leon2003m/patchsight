package knownmod

import "testing"

func TestLookup(t *testing.T) {
	for _, c := range []struct{ path, vendor, product string }{
		{"github.com/AdguardTeam/AdGuardHome", "adguard", "adguardhome"},
		{"github.com/adguardteam/adguardhome", "adguard", "adguardhome"},
		{"github.com/openbao/openbao", "openbao", "openbao"},
		{"github.com/openbao/openbao/v2", "openbao", "openbao"},
		{"github.com/hashicorp/vault", "hashicorp", "vault"},
	} {
		m, ok := Lookup(c.path)
		if !ok || m.Vendor != c.vendor || m.Product != c.product {
			t.Errorf("Lookup(%q) = %+v, %v", c.path, m, ok)
		}
	}
	for _, p := range []string{"github.com/mikefarah/yq/v4", "go.etcd.io/bbolt", "github.com/ngoduykhanh/wireguard-ui", "example.com/x", ""} {
		if m, ok := Lookup(p); ok {
			t.Errorf("Lookup(%q) = %+v, want no entry (no verified NVD product)", p, m)
		}
	}
}

func TestBuiltInListIsValid(t *testing.T) {
	if len(allModules()) == 0 {
		t.Fatal("empty list")
	}
	if _, err := parse([]byte("[[module]]\npath=\"a/b\"\nname=\"x\"\nvendor=\"A:b\"\nproduct=\"p\"\n")); err == nil {
		t.Error("an invalid vendor must be refused")
	}
	if _, err := parse([]byte("[[module]]\npath=\"a/b\"\nname=\"x\"\nvendor=\"a\"\nproduct=\"p\"\n[[module]]\npath=\"A/B/v2\"\nname=\"x\"\nvendor=\"a\"\nproduct=\"p\"\n")); err == nil {
		t.Error("a duplicate must be refused")
	}
}

func TestLookupProbe(t *testing.T) {
	for _, c := range []struct{ id, vendor, product string }{
		{"glpi-agent", "glpi-project", "glpi_agent"},
		{"glpi", "glpi-project", "glpi"},
		{"apache-httpd", "apache", "http_server"},
		{"webdavcgi", "", ""}, // in the list, but the NVD dictionary has no product
	} {
		p, ok := LookupProbe(c.id)
		if !ok || p.Vendor != c.vendor || p.Product != c.product || p.Name == "" || p.Evidence == "" {
			t.Errorf("LookupProbe(%q) = %+v, %v", c.id, p, ok)
		}
	}
	if p, ok := LookupProbe("file-glpi"); ok {
		t.Errorf("a generic version file must never get a product: %+v", p)
	}
	if _, err := parseProbes([]byte("[[probe]]\nid=\"x1\"\nname=\"x\"\nevidence=\"e\"\nvendor=\"a\"\n")); err == nil {
		t.Error("a vendor without a product must be refused")
	}
	if _, err := parseProbes([]byte("[[probe]]\nid=\"x1\"\nname=\"x\"\nevidence=\"e\"\n[[probe]]\nid=\"x1\"\nname=\"x\"\nevidence=\"e\"\n")); err == nil {
		t.Error("a duplicate must be refused")
	}
	if len(probeTable) == 0 {
		t.Error("empty probe list")
	}
}

// allModules returns the entries of the list. Only the tests need it (production code looks a module up by its path).
func allModules() []Module {
	out := make([]Module, 0, len(table))
	for _, m := range table {
		out = append(out, m)
	}
	return out
}
