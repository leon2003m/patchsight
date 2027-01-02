package web

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// A host with an OS that PatchSight cannot match is "not covered: OS not supported" in the host list and
// on the host page, for every family without support. A supported host (Alpine with the apk items too)
// shows neither.
func TestUnsupportedOSShown(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	hosts := map[string]string{
		"gentoo1": "Gentoo Linux", "tw1": "openSUSE Tumbleweed", "amzn1": "Amazon Linux 2023.6.20241010",
		"manjaro1": "Manjaro Linux", "bsd1": "FreeBSD 14.1-RELEASE", "alpedge1": "Alpine Linux edge",
		"deb1": "Debian GNU/Linux 12 (bookworm)", "alp1": "Alpine Linux v3.21", "arch1": "Arch Linux",
	}
	var snap []store.HostSnapshot
	for name, pretty := range hosts {
		snap = append(snap, store.HostSnapshot{Name: name, ZabbixID: name, PackagesAt: time.Now(), OS: inventory.OSFromPretty(pretty)})
	}
	if err := e.st.ReplaceSnapshot(context.Background(), snap); err != nil {
		t.Fatal(err)
	}
	list := do(e, "GET", "/hosts", viewer, nil).Body.String()
	if n := strings.Count(list, "unsupported OS"); n < 6 {
		t.Errorf("host list shows %d unsupported OS marks, want one for each of the 6 unsupported hosts", n)
	}
	for name, pretty := range hosts {
		want := inventory.OSFromPretty(pretty).ID == ""
		body := do(e, "GET", "/hosts/"+name, viewer, nil).Body.String()
		if got := strings.Contains(body, "Not covered: OS not supported."); got != want {
			t.Errorf("%s (%s): banner shown=%v, want %v", name, pretty, got, want)
		}
		if want && !strings.Contains(body, "not clean") {
			t.Errorf("%s: the banner must say that the host is not clean", name)
		}
	}
}
