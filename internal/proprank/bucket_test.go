package proprank

import (
	"slices"
	"strings"
	"testing"

	"patchsight/internal/store"
)

// referenceBucket restates the bucket rule independently of bucketOf.
func referenceBucket(kev bool, exposure, tier string) int {
	exposed := exposure == "internet" || exposure == "dmz" || exposure == "unknown"
	switch {
	case kev && exposed:
		return 0
	case exposed && tier == "now":
		return 1
	case kev:
		return 2
	}
	return 3
}

func TestPriorityBucketOrder(t *testing.T) {
	const old, young = "2026-11-01T00:00:00Z", "2026-11-10T00:00:00Z"
	sig := sigOn()
	sig.KEV["CVE-K"] = true
	sig.Exposure = map[string]string{"net": "internet", "inner": "lan", "adm": "mgmt"}
	netNow := onHost(prop(1, young, nowT("CVE-N", "curl", "LOW")), "net")
	lanKEV := onHost(prop(2, old, planT("CVE-K", "curl", "CRITICAL"), planT("CVE-K", "libcurl", "CRITICAL")), "inner")
	netKEV := onHost(prop(3, young, planT("CVE-K", "curl", "LOW")), "net")
	lanSoon := onHost(prop(4, old, soonT("CVE-S", "curl", "CRITICAL")), "inner")
	netSoon := onHost(prop(5, young, soonT("CVE-S", "curl", "LOW")), "net")
	mgmtNow := onHost(prop(6, old, nowT("CVE-N", "curl", "CRITICAL")), "adm")
	got := ids(Sort([]store.Proposal{lanSoon, mgmtNow, lanKEV, netSoon, netNow, netKEV}, sig))
	// 3: exposed+KEV; 1: exposed+now; 2: internal+KEV (beats internet tier-soon, 5);
	// then bucket "other" in the old order: tier now (mgmt, 6) before soon (internet 5 before lan 4)
	if want := []int64{3, 1, 2, 6, 5, 4}; !slices.Equal(got, want) {
		t.Fatalf("order %v, want %v", got, want)
	}
	for _, c := range []struct {
		name string
		a, b store.Proposal
	}{
		{"internet non-KEV tier-now beats LAN KEV", netNow, lanKEV},
		{"internet KEV beats LAN KEV", netKEV, lanKEV},
		{"internet KEV beats internet tier-now", netKEV, netNow},
		{"LAN KEV beats internet tier-soon non-KEV", lanKEV, netSoon},
	} {
		for _, in := range [][]store.Proposal{{c.a, c.b}, {c.b, c.a}} {
			if g := ids(Sort(in, sig)); g[0] != c.a.ID {
				t.Errorf("%s: %v", c.name, g)
			}
		}
	}
	names := map[int64]string{}
	for _, it := range Sort([]store.Proposal{netNow, lanKEV, netKEV, lanSoon}, sig) {
		names[it.ID] = it.Keys.Bucket
		if want := referenceBucket(it.Keys.KEV, it.Keys.Exposure, it.Keys.WorstTier); it.Keys.bucket != want {
			t.Errorf("proposal %d bucket %d, reference %d", it.ID, it.Keys.bucket, want)
		}
		if !strings.Contains(it.Reason(), it.Keys.Bucket+", tier") {
			t.Errorf("reason lacks bucket: %s", it.Reason())
		}
	}
	if names[3] != "exposed+KEV" || names[1] != "exposed+now" || names[2] != "internal+KEV" || names[4] != "other" {
		t.Errorf("bucket names %v", names)
	}
}

// Unknown exposure counts as exposed: a tier-now proposal of an unlisted host is in bucket 1.
func TestPriorityBucketUnknownExposureIsExposed(t *testing.T) {
	k := KeysOf(prop(1, "2026-11-01T00:00:00Z", nowT("CVE-A", "curl", "LOW")), Signals{})
	if k.Bucket != "exposed+now" {
		t.Errorf("bucket %q", k.Bucket)
	}
}
