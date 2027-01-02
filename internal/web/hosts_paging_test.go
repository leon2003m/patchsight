package web

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// /hosts sorts and pages over all hosts (the store cuts the page in SQL): every header is a sort link, the order is
// right in both directions, and ?per= and ?page= reach every host.
func TestHostsPageSortsAndPagesAllHosts(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	no := false
	var snaps []store.HostSnapshot
	for i := 0; i < 12; i++ {
		var ps []inventory.Package
		for j := 0; j <= i; j++ { // host-NN has NN+1 packages: the package sort follows the name sort
			ps = append(ps, inventory.Package{Name: fmt.Sprintf("p%d", j), Version: "1", Arch: "amd64"})
		}
		snaps = append(snaps, store.HostSnapshot{Name: fmt.Sprintf("host-%02d", i), ZabbixID: fmt.Sprint(i + 1), PackagesAt: time.Now(), RebootRequired: &no,
			OS: inventory.OS{ID: "debian", Version: "12"}, Packages: ps})
	}
	if err := e.st.ReplaceSnapshot(context.Background(), snaps); err != nil {
		t.Fatal(err)
	}
	if err := e.st.RefreshRollups(context.Background()); err != nil {
		t.Fatal(err)
	}
	order := func(path string) []string {
		b := getBody(t, e, viewer, path)
		var out []string
		for _, part := range strings.Split(b, `<td class="hn"><a href="/hosts/`)[1:] {
			out = append(out, part[:strings.Index(part, `"`)])
		}
		return out
	}
	b := getBody(t, e, viewer, "/hosts")
	for _, h := range []string{"Host", "IP", "Type", "Packages", "Containers", "OS", "CVEs", "Data", "Reboot needed"} {
		if !strings.Contains(b, `class="sortlink" href="/hosts?`) || !strings.Contains(b, h+"</a></th>") {
			t.Errorf("header %q is not a sort link", h)
		}
	}
	if got := order("/hosts?sort=host&dir=asc&per=5"); fmt.Sprint(got) != "[host-00 host-01 host-02 host-03 host-04]" {
		t.Errorf("host asc page 1: %v", got)
	}
	if got := order("/hosts?sort=host&dir=desc&per=5&page=3"); fmt.Sprint(got) != "[host-01 host-00]" {
		t.Errorf("host desc page 3: %v", got)
	}
	if got := order("/hosts?sort=packages&dir=desc&per=5"); fmt.Sprint(got) != "[host-11 host-10 host-09 host-08 host-07]" {
		t.Errorf("packages desc: %v", got)
	}
	if got := order("/hosts?sort=packages&dir=asc&per=5&page=2"); fmt.Sprint(got) != "[host-05 host-06 host-07 host-08 host-09]" {
		t.Errorf("packages asc page 2: %v", got)
	}
	if got := order("/hosts?per=500"); len(got) != 12 {
		t.Errorf("one page of all hosts: %d", len(got))
	}
	if !strings.Contains(b, `name="per"`) || !strings.Contains(getBody(t, e, viewer, "/hosts?per=5"), `rel="next"`) {
		t.Error("no page size selector or pager")
	}
}
