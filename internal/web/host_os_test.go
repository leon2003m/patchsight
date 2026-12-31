package web

import (
	"net/http"
	"strings"
	"testing"

	"patchsight/internal/store"
)

const hostOSText = "Ubuntu 24.04.5 LTS"

// A host package row shows the host's exact OS under it, like a container row
// shows its image; a container row keeps the image and does not show the OS.
func TestHostPackageRowsShowHostOS(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	small := "<small>" + hostOSText + "</small>"

	// CVE page: host row with the OS in <small>; container row with the image, no OS
	hostPage := do(e.env, "GET", "/cves/CVE-2026-1000", uGAdmin, nil).Body.String()
	if !strings.Contains(hostPage, "host package<br>"+small) {
		t.Errorf("CVE page: host package row lacks the OS")
	}
	ctrPage := do(e.env, "GET", "/cves/"+imgCVE, uGAdmin, nil).Body.String()
	if !strings.Contains(ctrPage, "container shared-alpha-web<br><small>"+leakSharedRepo) || strings.Contains(ctrPage, hostOSText) {
		t.Errorf("CVE page: container row lost the image or shows the OS")
	}

	// /vulns: host package rows with the OS, container rows without
	list := do(e.env, "GET", "/vulns?view=findings&q=CVE-2026-1000", uGAdmin, nil).Body.String()
	if !strings.Contains(list, `<small class="loc">host package &middot; `+hostOSText+`</small>`) && !strings.Contains(list, `<small class="loc">host package · `+hostOSText+`</small>`) {
		t.Errorf("/vulns: host package row lacks the OS")
	}
	cl := do(e.env, "GET", "/vulns?view=findings&q="+imgCVE, uGAdmin, nil).Body.String()
	if !strings.Contains(cl, `<small class="loc">container `) || strings.Contains(cl, hostOSText) {
		t.Errorf("/vulns: container row lost its name or shows the OS")
	}

	// host vulns page: the OS package source shows the OS
	hv := do(e.env, "GET", "/hosts/alpha-web/vulns", uGAdmin, nil).Body.String()
	if !strings.Contains(hv, `<span class="src">OS package</span><br>`+small) {
		t.Errorf("host vulns: OS package source lacks the OS")
	}

	// assessed list on /vulns
	w := e.postForm(t, uAAdmin, "/hosts/alpha-web/assess", assessForm1("CVE-2026-1000", store.AssessNotAffected))
	if w.Code != http.StatusSeeOther {
		t.Fatalf("assess: %d", w.Code)
	}
	al := do(e.env, "GET", "/vulns?view=findings&q=CVE-2026-1000", uGAdmin, nil).Body.String()
	if !strings.Contains(al, "host package<br>"+small) {
		t.Errorf("assessed list: host package row lacks the OS")
	}
}
