package cryptopolicy

import "testing"

func TestRuleValidate(t *testing.T) {
	ok := Rule{Category: CatCipher, Severity: High}
	cases := []struct {
		name string
		mod  func(r *Rule)
		bad  bool
	}{
		{"valid", func(r *Rule) {}, false},
		{"unknown category", func(r *Rule) { r.Category = "nope" }, true},
		{"empty category", func(r *Rule) { r.Category = "" }, true},
		{"severity unknown value", func(r *Rule) { r.Severity = Unknown }, true},
		{"severity none", func(r *Rule) { r.Severity = None }, true},
		{"severity lower case", func(r *Rule) { r.Severity = "high" }, true},
		{"negative min", func(r *Rule) { r.MinBits = -1 }, true},
		{"negative max", func(r *Rule) { r.MaxBits = -1 }, true},
		{"min above max", func(r *Rule) { r.MinBits, r.MaxBits = 4096, 2048 }, true},
		{"min only", func(r *Rule) { r.MinBits = 99999 }, false},
		{"bad glob", func(r *Rule) { r.Algorithm = "[" }, true},
		{"bad param glob", func(r *Rule) { r.Param = "a[" }, true},
		{"newline in reason", func(r *Rule) { r.Reason = "a\nb" }, true},
		{"nul in id", func(r *Rule) { r.ID = "a\x00" }, true},
		{"empty tag", func(r *Rule) { r.Tags = []string{""} }, true},
		{"tag with comma", func(r *Rule) { r.Tags = []string{"a,b"} }, true},
		{"tag with space", func(r *Rule) { r.Tags = []string{"a b"} }, true},
		{"unicode reason", func(r *Rule) { r.Reason = "schwach ä☃" }, false},
	}
	for _, tc := range cases {
		r := ok
		tc.mod(&r)
		if err := r.Validate(); (err != nil) != tc.bad {
			t.Errorf("%s: err=%v, bad=%v", tc.name, err, tc.bad)
		}
	}
}

func TestSeverityOfRankRoundTrip(t *testing.T) {
	for _, s := range []string{High, Medium, Low, Unknown, Info} {
		if got := SeverityOfRank(Rank(s)); got != s {
			t.Errorf("%s -> %d -> %s", s, Rank(s), got)
		}
	}
	for _, r := range []int{0, -1, 99} {
		if SeverityOfRank(r) != None {
			t.Errorf("rank %d must map to NONE", r)
		}
	}
	if Rank("garbage") != 0 || Rank("") != 0 {
		t.Error("an unknown severity has rank 0")
	}
}

func TestPolicyNewRulesAndHash(t *testing.T) {
	if _, err := New([]Rule{{Category: "x", Severity: High}}, false); err == nil {
		t.Error("an invalid user rule must be rejected")
	}
	d := Default()
	rules := d.Rules()
	if len(rules) == 0 {
		t.Fatal("no default rules")
	}
	rules[0].Severity = "tampered"
	if d.Rules()[0].Severity == "tampered" {
		t.Error("Rules must return a copy")
	}
	user := []Rule{{Category: CatCipher, Algorithm: "rc4", Severity: Low, Tags: []string{"x"}}}
	p, err := New(user, false)
	if err != nil {
		t.Fatal(err)
	}
	if p.Hash() == d.Hash() {
		t.Error("the hash must change with the rules")
	}
	if p.Rules()[0].ID != "user-1" {
		t.Errorf("a rule without an id gets user-N: %q", p.Rules()[0].ID)
	}
	// A user rule comes first: it wins over the default; a replacing policy has no defaults.
	if v := p.Eval(CatCipher, "RC4", "", 0); v.Severity != Low || v.Tags != ",x," {
		t.Errorf("user rule must win: %+v", v)
	}
	rp, _ := New(user, true)
	if v := rp.Eval(CatCipher, "3des", "", 0); v.Rank != 0 {
		t.Errorf("replace drops the defaults: %+v", v)
	}
}

// A size bound only matches an observation with a known size: an unknown size
// (0 or negative) must not be taken as "small enough", it falls through to the next rule.
func TestEvalBitBounds(t *testing.T) {
	p, err := New([]Rule{
		{ID: "small", Category: CatPubkey, Algorithm: "rsa", MaxBits: 2047, Severity: High},
		{ID: "any", Category: CatPubkey, Algorithm: "rsa", Severity: Info},
		{ID: "big", Category: CatPubkey, Algorithm: "ed*", MinBits: 100, Severity: Low},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		alg  string
		bits int
		rule string
	}{
		{"rsa", 1024, "small"}, {"RSA", 2047, "small"}, {"rsa", 2048, "any"}, {"rsa", 0, "any"}, {"rsa", -5, "any"},
		{"ed25519", 256, "big"}, {"ed25519", 0, ""}, {"ed25519", 99, ""}, {"dsa", 1024, ""},
	} {
		if v := p.Eval(CatPubkey, tc.alg, "", tc.bits); v.Rule != tc.rule {
			t.Errorf("%s/%d: rule %q, want %q", tc.alg, tc.bits, v.Rule, tc.rule)
		}
	}
	// A glob that does not compile never matches (and never panics).
	if glob("[", "x") {
		t.Error("a broken pattern must not match")
	}
}
