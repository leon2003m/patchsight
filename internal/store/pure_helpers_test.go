package store

import (
	"strings"
	"testing"
	"time"

	"patchsight/internal/cryptopolicy"
)

func TestStaleSinceHelpers(t *testing.T) {
	t.Parallel()
	if !StaleSinceTime("").IsZero() || !StaleSinceTime("garbage").IsZero() {
		t.Error("empty or unreadable value must be the zero time")
	}
	want := time.Date(2026, 11, 28, 3, 15, 7, 500, time.UTC)
	if got := StaleSinceTime(want.Format(time.RFC3339Nano)); !got.Equal(want) {
		t.Errorf("%v", got)
	}
	for in, out := range map[string]string{
		"":                               "an unknown time",
		"garbage":                        "an unknown time",
		"2026-11-28T03:15:07Z":           "2026-11-28 03:15 UTC",
		"2026-11-28T05:15:07+02:00":      "2026-11-28 03:15 UTC", // shown in UTC whatever the stored offset
		"2026-11-28T03:15:59.999999999Z": "2026-11-28 03:15 UTC",
	} {
		if got := StaleSinceLabel(in); got != out {
			t.Errorf("StaleSinceLabel(%q) = %q want %q", in, got, out)
		}
	}
}

func TestImpactLabelCoversEveryImpact(t *testing.T) {
	t.Parallel()
	seen := map[string]string{}
	for _, c := range Impacts {
		l := ImpactLabel(c)
		if l == "" || l == Unknown {
			t.Errorf("impact %q has no label", c)
		}
		if prev, dup := seen[l]; dup {
			t.Errorf("label %q is used by %q and %q", l, prev, c)
		}
		seen[l] = c
	}
	for _, c := range []string{"", "nonsense", Unknown} {
		if ImpactLabel(c) != Unknown {
			t.Errorf("ImpactLabel(%q) = %q, want %q", c, ImpactLabel(c), Unknown)
		}
	}
}

func TestCVEHeadFirstText(t *testing.T) {
	t.Parallel()
	row := func(title string) ListedFinding { return ListedFinding{Finding: Finding{Title: title}} }
	pick := func(f *ListedFinding) string { return f.Title }
	for _, c := range []struct {
		name string
		h    CVEHead
		want string
	}{
		{"nothing", CVEHead{}, ""},
		{"first open row wins", CVEHead{Rows: []ListedFinding{row("a"), row("b")}, Assessed: []ListedFinding{row("c")}}, "a"},
		{"skips empty open rows", CVEHead{Rows: []ListedFinding{row(""), row("b")}, Assessed: []ListedFinding{row("c")}}, "b"},
		{"falls back to assessed rows", CVEHead{Rows: []ListedFinding{row("")}, Assessed: []ListedFinding{row(""), row("c")}}, "c"},
		{"only assessed rows", CVEHead{Assessed: []ListedFinding{row("c")}}, "c"},
		{"all empty", CVEHead{Rows: []ListedFinding{row("")}, Assessed: []ListedFinding{row("")}}, ""},
	} {
		if got := c.h.FirstText(pick); got != c.want {
			t.Errorf("%s: %q want %q", c.name, got, c.want)
		}
	}
}

func TestCryptoTimeStringIsUTCAndSortsAsText(t *testing.T) {
	t.Parallel()
	loc := time.FixedZone("x", 2*3600)
	a := time.Date(2026, 12, 9, 1, 30, 5, 999, loc) // 2026-12-08 23:30:05 UTC
	if got := CryptoTimeString(a); got != "2026-12-08T23:30:05Z" {
		t.Errorf("%q", got)
	}
	b := a.Add(time.Second)
	if !(CryptoTimeString(a) < CryptoTimeString(b)) {
		t.Error("the stored text must sort like the time")
	}
}

func TestCryptoHostOrder(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		key  string
		desc bool
		want string
	}{
		{"host", false, "h.owner, h.owner_kind"},
		{"host", true, "h.owner DESC, h.owner_kind"},
		{"endpoints", true, "h.endpoints DESC, h.owner"},
		{"first_seen", false, "h.first_probe, h.owner"},
		{"last_seen", true, "h.last_probe DESC, h.owner"},
		{"", false, "h.rank DESC, h.owner, h.owner_kind"}, // default: worst verdict first
		{"", true, "h.rank, h.owner, h.owner_kind"},       // reversed: best first
		{"unknown-key", false, "h.rank DESC, h.owner, h.owner_kind"},
	} {
		if got := (CryptoSort{Key: c.key, Desc: c.desc}).hostOrder(); got != c.want {
			t.Errorf("key %q desc %v: %q want %q", c.key, c.desc, got, c.want)
		}
	}
}

// The sort key is a closed set: a value from the URL can never reach the SQL text.
func TestCryptoOrdersNeverEchoTheKey(t *testing.T) {
	t.Parallel()
	evil := "host; DROP TABLE crypto_endpoints"
	for _, o := range []string{(CryptoSort{Key: evil}).hostOrder(), (CryptoSort{Key: evil, Desc: true}).hostOrder(), (CryptoSort{Key: evil}).endpointOrder()} {
		if strings.Contains(o, "DROP") || strings.Contains(o, ";") {
			t.Errorf("sort key reached the SQL: %q", o)
		}
	}
}

func TestSeverityRankRoundTrip(t *testing.T) {
	t.Parallel()
	order := []string{cryptopolicy.High, cryptopolicy.Medium, cryptopolicy.Low, cryptopolicy.Unknown, cryptopolicy.Info}
	prev := 1 << 30
	for _, s := range order {
		r := rankOfSeverity(s)
		if r >= prev {
			t.Errorf("rank of %s (%d) must be below the previous one (%d)", s, r, prev)
		}
		prev = r
		if got := severityOfRank(r); got != s {
			t.Errorf("round trip %s -> %d -> %s", s, r, got)
		}
		if rankOfSeverity(strings.ToLower(s)) != r {
			t.Errorf("rank of %s is case-sensitive", s)
		}
	}
	if rankOfSeverity("bogus") != 0 || severityOfRank(0) != cryptopolicy.None || severityOfRank(99) != cryptopolicy.None {
		t.Error("unknown severity ranks 0 and maps back to none")
	}
}

func TestKnownFactAllowedValuesAndKernelGroupKey(t *testing.T) {
	t.Parallel()
	if got := (KnownFact{Values: []string{"a", "b"}}).AllowedValues(); got != "a b" {
		t.Errorf("%q", got)
	}
	if (KnownFact{}).AllowedValues() != "" {
		t.Error("free text key has no allowed values")
	}
	if got := KernelGroupKey("linux", "6.1.5", "linux-image-6.1", "6.1.5-1"); got != [2]string{"linux", "6.1.5"} {
		t.Errorf("source build is the key: %v", got)
	}
	if got := KernelGroupKey("", "", "linux-image-6.1", "6.1.5-1"); got != [2]string{"linux-image-6.1", "6.1.5-1"} {
		t.Errorf("no source: the package is the key: %v", got)
	}
}
