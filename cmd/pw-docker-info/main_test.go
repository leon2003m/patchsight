package main

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const secret = "SUPERSECRET-ENV-VALUE"

const cid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
const iid = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

type ent struct {
	name, link string
	typ        byte
	body       string
}

func mkTar(es []ent) []byte {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, e := range es {
		h := &tar.Header{Name: e.name, Typeflag: e.typ, Mode: 0o644, Size: int64(len(e.body)), Linkname: e.link}
		if e.typ != tar.TypeReg {
			h.Size = 0
		}
		_ = tw.WriteHeader(h)
		if e.typ == tar.TypeReg {
			_, _ = tw.Write([]byte(e.body))
		}
	}
	_ = tw.Close()
	return b.Bytes()
}

// fakeDocker answers like a daemon that puts a secret into every JSON answer. It records every request.
func fakeDocker(t *testing.T, archives map[string][]byte) (sock string, seen *[]string) {
	t.Helper()
	var reqs []string
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		reqs = append(reqs, r.Method+" "+r.URL.Path)
		switch {
		case r.URL.Path == "/containers/"+cid+"/json":
			io.WriteString(w, `{"Config":{"Image":"nginx:1","Env":["TOKEN=`+secret+`"]},"Mounts":[{"Source":"/`+secret+`"}]}`)
		case r.URL.Path == "/containers/json":
			io.WriteString(w, `[{"Id":"`+cid+`","Names":["/web"],"Image":"`+iid+`","ImageID":"`+iid+`","State":"running",
 "Env":["TOKEN=`+secret+`"],"Command":"`+secret+`","Mounts":[{"Source":"/`+secret+`"}],
 "Labels":{"com.docker.compose.project":"shop","com.docker.compose.project.working_dir":"/srv/shop",
 "com.docker.compose.project.config_files":"/srv/shop/c.yml","password":"`+secret+`"},
 "HostConfig":{"NetworkMode":"`+secret+`"}}]`)
		case strings.HasPrefix(r.URL.Path, "/images/") && strings.HasSuffix(r.URL.Path, "/json"):
			io.WriteString(w, `{"RepoDigests":["nginx@sha256:`+strings.Repeat("b", 64)+`","evil `+secret+`"],
 "Config":{"Env":["K=`+secret+`"]},"Id":"`+iid+`"}`)
		case strings.HasSuffix(r.URL.Path, "/archive"):
			p := r.URL.Query().Get("path")
			a, ok := archives[p]
			if !ok {
				w.WriteHeader(404)
				io.WriteString(w, `{"message":"`+secret+` Could not find the file"}`)
				return
			}
			w.Write(a)
		default:
			w.WriteHeader(500)
			io.WriteString(w, secret)
		}
	})
	sock = filepath.Join(t.TempDir(), "docker.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mux}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return sock, &reqs
}

func newTS(t *testing.T, archives map[string][]byte, max int64) (*httptest.Server, *[]string) {
	sock, seen := fakeDocker(t, archives)
	ts := httptest.NewServer(newServer(sock, max))
	t.Cleanup(ts.Close)
	return ts, seen
}

func do(t *testing.T, method, url string) (int, string) {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), method, url, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestNoSecretInAnyAnswer(t *testing.T) {
	ar := map[string][]byte{"/etc/os-release": mkTar([]ent{{name: "os-release", typ: tar.TypeReg, body: "PRETTY_NAME=x\n"}})}
	ts, seen := newTS(t, ar, 1<<20)
	urls := []string{
		"/v1/containers", "/v1/containers?format=tsv",
		"/v1/images/" + iid + "/repodigests", "/v1/images/" + iid + "/repodigests?format=text",
		"/v1/containers/" + cid + "/files?path=/etc/os-release",
		"/v1/containers/" + cid + "/files?path=/var/lib/dpkg/status", // 404 from the daemon with the secret in its body
		"/v1/containers/" + cid + "/files?path=/etc/shadow",
		"/nothing",
	}
	for _, u := range urls {
		code, body := do(t, "GET", ts.URL+u)
		if strings.Contains(body, secret) || strings.Contains(body, "Env") || strings.Contains(body, "Mounts") {
			t.Errorf("%s (%d) leaks: %s", u, code, body)
		}
	}
	code, body := do(t, "GET", ts.URL+"/v1/containers")
	if code != 200 || !strings.Contains(body, `"com.docker.compose.project":"shop"`) || strings.Contains(body, "password") {
		t.Errorf("container list: %d %s", code, body)
	}
	_, body = do(t, "GET", ts.URL+"/v1/containers?format=tsv")
	want := strings.Join([]string{cid, "web", "nginx:1", iid, "running", "shop", "/srv/shop", "/srv/shop/c.yml"}, "\x1f") + "\n"
	if body != want {
		t.Errorf("tsv = %q", body)
	}
	_, body = do(t, "GET", ts.URL+"/v1/images/"+iid+"/repodigests")
	if strings.TrimSpace(body) != `["nginx@sha256:`+strings.Repeat("b", 64)+`"]` {
		t.Errorf("digests = %s", body)
	}
	if !strings.Contains(strings.Join(*seen, "\n"), "GET /containers/"+cid+"/json") {
		t.Error("Config.Image is read with one inspect per container")
	}
}

func TestMethodsAndPaths(t *testing.T) {
	ts, _ := newTS(t, nil, 1<<20)
	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH", "HEAD"} {
		if code, _ := do(t, m, ts.URL+"/v1/containers"); code != 405 {
			t.Errorf("%s = %d", m, code)
		}
	}
	for _, u := range []string{"/", "/v1", "/v1/containers/x", "/containers/json", "/v2/containers", "/v1/containers/" + cid + "/json", "/v1/containers/" + cid + "/exec"} {
		if code, _ := do(t, "GET", ts.URL+u); code != 404 {
			t.Errorf("%s = %d", u, code)
		}
	}
}

func TestBadIDs(t *testing.T) {
	ts, seen := newTS(t, nil, 1<<20)
	for _, u := range []string{
		"/v1/containers/XYZ/files?path=/etc/os-release",
		"/v1/containers/..%2f..%2fetc/files?path=/etc/os-release",
		"/v1/containers/" + cid + "x/files?path=/etc/os-release",
		"/v1/containers/abc/files?path=/etc/os-release",
		"/v1/images/latest/repodigests",
		"/v1/images/sha256:zz/repodigests",
		"/v1/containers/" + cid + "/files?path=/etc/passwd",
		"/v1/containers/" + cid + "/files?path=/etc/os-release/../shadow",
		"/v1/containers/" + cid + "/files?path=/var/lib/rpm/",
		"/v1/containers/" + cid + "/files",
	} {
		code, _ := do(t, "GET", ts.URL+u)
		if code != 400 && code != 404 {
			t.Errorf("%s = %d", u, code)
		}
	}
	if len(*seen) != 0 {
		t.Errorf("Docker was called for bad input: %v", *seen)
	}
}

func readTar(t *testing.T, b string) map[string]string {
	t.Helper()
	out := map[string]string{}
	tr := tar.NewReader(strings.NewReader(b))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		d, _ := io.ReadAll(tr)
		if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeDir {
			t.Errorf("entry type %c", h.Typeflag)
		}
		out[h.Name] = string(d)
	}
}

func files(p string) string {
	return "/v1/containers/" + cid + "/files?path=" + url.QueryEscape(p)
}

func TestFilesSymlinksAndDirs(t *testing.T) {
	ar := map[string][]byte{
		"/etc/os-release":       mkTar([]ent{{name: "os-release", typ: tar.TypeSymlink, link: "../usr/lib/os-release"}}),
		"/usr/lib/os-release":   mkTar([]ent{{name: "os-release", typ: tar.TypeReg, body: "PRETTY_NAME=Debian\n"}}),
		"/var/lib/dpkg/status":  mkTar([]ent{{name: "status", typ: tar.TypeSymlink, link: "/etc/shadow"}}),
		"/var/lib/rpm":          mkTar([]ent{{name: "rpm", typ: tar.TypeSymlink, link: "../../../usr/lib/sysimage/rpm"}}),
		"/usr/lib/sysimage/rpm": mkTar([]ent{{name: "rpm/", typ: tar.TypeDir}, {name: "rpm/rpmdb.sqlite", typ: tar.TypeReg, body: "DB"}}),
		"/var/lib/pacman/local": mkTar([]ent{{name: "local/", typ: tar.TypeDir}, {name: "local/a-1/", typ: tar.TypeDir},
			{name: "local/a-1/desc", typ: tar.TypeReg, body: "%NAME%\na\n"}, {name: "local/evil", typ: tar.TypeSymlink, link: "/etc/shadow"}}),
		"/usr/lib/apk/db/installed": mkTar([]ent{{name: "installed", typ: tar.TypeReg, body: "P:a\n"}, {name: "../../etc/passwd", typ: tar.TypeReg, body: "x"}}),
	}
	ts, _ := newTS(t, ar, 1<<20)

	code, body := do(t, "GET", ts.URL+files("/etc/os-release"))
	if m := readTar(t, body); code != 200 || m["os-release"] != "PRETTY_NAME=Debian\n" || len(m) != 1 {
		t.Errorf("os-release via symlink: %d %v", code, m)
	}
	if code, _ = do(t, "GET", ts.URL+files("/var/lib/dpkg/status")); code != 404 {
		t.Errorf("symlink to a path outside the allowlist = %d", code)
	}
	code, body = do(t, "GET", ts.URL+files("/var/lib/rpm"))
	if m := readTar(t, body); code != 200 || m["rpm/rpmdb.sqlite"] != "DB" {
		t.Errorf("rpm dir via symlink: %d %v", code, m)
	}
	if code, _ = do(t, "GET", ts.URL+files("/var/lib/pacman/local")); code != 422 {
		t.Errorf("symlink inside a directory = %d", code)
	}
	if code, _ = do(t, "GET", ts.URL+files("/usr/lib/apk/db/installed")); code != 422 {
		t.Errorf("path escape in the tar = %d", code)
	}
}

func TestSizeCap(t *testing.T) {
	ar := map[string][]byte{"/var/lib/dpkg/status": mkTar([]ent{{name: "status", typ: tar.TypeReg, body: strings.Repeat("a", 100)}})}
	ts, _ := newTS(t, ar, 99)
	if code, _ := do(t, "GET", ts.URL+files("/var/lib/dpkg/status")); code != 413 {
		t.Errorf("over the cap = %d", code)
	}
	ts, _ = newTS(t, ar, 100)
	if code, _ := do(t, "GET", ts.URL+files("/var/lib/dpkg/status")); code != 200 {
		t.Errorf("at the cap = %d", code)
	}
}

func TestDockerDown(t *testing.T) {
	ts := httptest.NewServer(newServer(filepath.Join(t.TempDir(), "none.sock"), 1<<20))
	defer ts.Close()
	code, body := do(t, "GET", ts.URL+"/v1/containers")
	if code != 502 || strings.Contains(body, "dial") || strings.Contains(body, "none.sock") {
		t.Errorf("%d %s", code, body)
	}
}

func TestListenFlagSocket(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.sock")
	l, err := listener(p)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o600 {
		t.Errorf("socket mode %v", st.Mode())
	}
	t.Setenv("LISTEN_FDS", "1")
	t.Setenv("LISTEN_PID", "1")
	if _, err := listener(""); err == nil {
		t.Error("a foreign LISTEN_PID must be refused")
	}
}
