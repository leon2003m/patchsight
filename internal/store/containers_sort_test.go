package store

import (
	"fmt"
	"slices"
	"testing"
)

// The container image keys "digest", "scan" and "findings" order all images, both ways.
func TestContainerInventorySortKeys(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, false)
	d1, d2, d3, d4 := imgDig(1), imgDig(2), imgDig(3), imgDig(4)
	e.snap(host("a",
		ctr("aa", d1, "r/aa", ""), // scanned, one LOW finding
		ctr("bb", d2, "r/bb", ""), // scanned, one CRITICAL finding
		ctr("cc", d3, "r/cc", ""), // scanned, two HIGH findings
		ctr("dd", d4, "r/dd", ""), // not scanned (pending)
	))
	e.scan(d1, nil, ifnd("CVE-1", "p", "1", "LOW", ""))
	e.scan(d2, nil, ifnd("CVE-2", "p", "1", "CRITICAL", ""))
	e.scan(d3, nil, ifnd("CVE-3", "p", "1", "HIGH", ""), ifnd("CVE-4", "q", "1", "HIGH", ""))
	names := func(sort string, desc bool) []string {
		t.Helper()
		inv, err := e.s.ContainerInventoryScoped(e.ctx, AllScope, ContainerFilter{Sort: sort, Desc: desc, Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, im := range inv.Images {
			out = append(out, ImageRepo(im.Refs[0].Ref))
		}
		return out
	}
	repos := func(a ...string) []string {
		var out []string
		for _, x := range a {
			out = append(out, ImageRepo("r/"+x+":1"))
		}
		return out
	}
	for _, tc := range []struct {
		sort string
		asc  []string
	}{
		{"digest", repos("aa", "bb", "cc", "dd")},   // sha256:...01 < 02 < 03 < 04
		{"scan", repos("aa", "bb", "cc", "dd")},     // scanned first (ties by name), pending last
		{"findings", repos("dd", "aa", "cc", "bb")}, // none, then LOW, HIGH x2, CRITICAL: ascending is least severe first
	} {
		got := names(tc.sort, false)
		want := tc.asc
		if tc.sort == "findings" { // the key is "more severe is larger", so ascending lists the unscanned image first
			want = repos("dd", "aa", "cc", "bb")
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s asc: got %v, want %v", tc.sort, got, want)
		}
		rev := names(tc.sort, true)
		if tc.sort == "digest" {
			// descending reverses the digest text order
			if fmt.Sprint(rev) != fmt.Sprint(repos("dd", "cc", "bb", "aa")) {
				t.Errorf("digest desc: %v", rev)
			}
			continue
		}
		if tc.sort == "scan" && fmt.Sprint(rev) != fmt.Sprint(repos("dd", "aa", "bb", "cc")) {
			t.Errorf("scan desc: %v", rev)
		}
		if tc.sort == "findings" && !slices.Equal(rev, repos("bb", "cc", "aa", "dd")) {
			t.Errorf("findings desc: %v", rev)
		}
	}
}
