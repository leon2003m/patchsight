package vuln

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Multi-arch: the scanned digest is an index that Harbor does not store; its
// linux/amd64 child is the artifact with the report.
var (
	hbIndex = "sha256:" + strings.Repeat("1", 64)
	hbArm   = "sha256:" + strings.Repeat("2", 64)
)

type hbIndexServer struct {
	manifest string // "ok" | "bearer" | "policy"
	list     string // "ok" | "noindex" | "noamd64"
	noAmd64  bool
	reportAs string // artifact digest inside the report ("" = child)
	reqs     []string
}

func (h *hbIndexServer) start(t *testing.T) string {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.reqs = append(h.reqs, r.URL.Path)
		p := r.URL.Path
		switch {
		case strings.Contains(p, "/manifests/"):
			switch h.manifest {
			case "policy":
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, PolicyMarker())
				return
			case "bearer":
				if r.Header.Get("Authorization") != "Bearer tok123" {
					w.Header().Set("Www-Authenticate", `Bearer realm="`+srv.URL+`/service/token",service="harbor-registry",scope="repository:dockerhub/library/nginx:pull"`)
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
			}
			plat := "amd64"
			if h.noAmd64 {
				plat = "s390x"
			}
			fmt.Fprintf(w, `{"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"digest":%q,"platform":{"os":"linux","architecture":"arm64"}},{"digest":%q,"platform":{"os":"linux","architecture":%q}}]}`, hbArm, hbDigest, plat)
		case p == "/service/token":
			if r.URL.Query().Get("service") != "harbor-registry" {
				t.Errorf("token query: %v", r.URL.RawQuery)
			}
			fmt.Fprint(w, `{"token":"tok123"}`)
		case strings.HasSuffix(p, "/artifacts"):
			if h.list == "noindex" {
				fmt.Fprint(w, `[]`)
				return
			}
			arch := "amd64"
			if h.list == "noamd64" {
				arch = "s390x"
			}
			fmt.Fprintf(w, `[{"digest":"sha256:%s","references":[]},{"digest":%q,"references":[{"child_digest":%q,"platform":{"os":"linux","architecture":%q}}]}]`, strings.Repeat("9", 64), hbIndex, hbDigest, arch)
		case strings.HasSuffix(p, "/artifacts/"+hbIndex):
			http.NotFound(w, r)
		case strings.HasSuffix(p, "/artifacts/"+hbDigest):
			fmt.Fprintf(w, `{"digest":%q,"scan_overview":{%q:{"scan_status":"Success"}}}`, hbDigest, hbMime)
		case strings.HasSuffix(p, "/additions/vulnerabilities"):
			d := hbDigest
			if h.reportAs != "" {
				d = h.reportAs
			}
			_ = json.NewEncoder(w).Encode(hbReport(hbNow, d, hbVuln("CVE-2024-1", "libssl3", "3.0.1-1", "3.0.2-1", "High")))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://") + "/dockerhub/library/nginx@" + hbIndex
}

func TestHarborIndexResolvedToChild(t *testing.T) {
	for _, mode := range []string{"ok", "bearer", "policy"} { // policy: manifest blocked, artifact list used
		t.Run(mode, func(t *testing.T) {
			hs := &hbIndexServer{manifest: mode}
			ref := hs.start(t)
			rep, err := hbClient().HarborReport(context.Background(), ref)
			if err != nil || len(rep.Findings) != 1 {
				t.Fatalf("%v %+v", err, rep)
			}
			if !strings.HasSuffix(hs.reqs[0], "/artifacts/"+hbIndex) {
				t.Errorf("index digest must be tried first: %v", hs.reqs)
			}
			if !strings.Contains(strings.Join(hs.reqs, " "), "/artifacts/"+hbDigest+"/additions/vulnerabilities") {
				t.Errorf("child report not read: %v", hs.reqs)
			}
		})
	}
}

func TestHarborIndexNotResolvable(t *testing.T) {
	for name, c := range map[string]struct {
		hs   *hbIndexServer
		want string
	}{
		"no amd64 in manifest":               {&hbIndexServer{manifest: "ok", noAmd64: true}, "no linux/amd64"},
		"manifest blocked, index not listed": {&hbIndexServer{manifest: "policy", list: "noindex"}, "not in the artifact list"},
		"manifest blocked, no amd64 child":   {&hbIndexServer{manifest: "policy", list: "noamd64"}, "no linux/amd64 child"},
		"child report names another digest":  {&hbIndexServer{manifest: "ok", reportAs: hbIndex}, "another digest"},
	} {
		t.Run(name, func(t *testing.T) {
			ref := c.hs.start(t)
			_, err := hbClient().HarborReport(context.Background(), ref)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want %q, got %v", c.want, err)
			}
		})
	}
	// The platform is configurable.
	hs := &hbIndexServer{manifest: "ok"}
	ref := hs.start(t)
	h := hbClient()
	h.Platform = "linux/s390x"
	if _, err := h.HarborReport(context.Background(), ref); err == nil || !strings.Contains(err.Error(), "no linux/s390x") {
		t.Errorf("platform: %v", err)
	}
}

func TestHarborTokenRealmOffHostRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/manifests/") {
			w.Header().Set("Www-Authenticate", `Bearer realm="http://other.example/token"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	_, err := hbClient().HarborReport(context.Background(), strings.TrimPrefix(srv.URL, "http://")+"/dockerhub/library/nginx@"+hbIndex)
	if err == nil || !strings.Contains(err.Error(), "realm is not on the registry host") {
		t.Fatalf("%v", err)
	}
}
