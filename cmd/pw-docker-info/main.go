// Command pw-docker-info is a tiny read-only service for the PatchSight Zabbix agent scripts.
//
// Access to docker.sock is root-equivalent, and a generic Docker API proxy still leaks
// container secrets (container inspect returns Config.Env, the archive API returns whole
// file systems). This program talks to Docker, but it never forwards a Docker answer.
// It builds each answer from a few named fields, and it copies only a fixed list of
// package database files out of a container. The one inspect call reads only Config.Image into a one-field struct. Keep it small: every line here runs with
// access to the Docker socket.
//
// It serves GET requests on a unix socket (systemd socket activation, or -listen):
//
//	/v1/containers                        all containers (JSON; ?format=tsv for the shell scripts)
//	/v1/images/<image id>/repodigests     the RepoDigests of one image (JSON array; ?format=text)
//	/v1/containers/<id>/files?path=<p>    a tar with the package database file <p> (allowlist only)
package main

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// allowedPaths is every path the scripts may read. Nothing else is ever requested from Docker.
var allowedPaths = map[string]bool{
	"/etc/os-release":           true,
	"/usr/lib/os-release":       true,
	"/var/lib/dpkg/status":      true,
	"/var/lib/pacman/local":     true,
	"/var/lib/rpm":              true,
	"/usr/lib/sysimage/rpm":     true,
	"/lib/apk/db/installed":     true,
	"/usr/lib/apk/db/installed": true,
}

// composeLabels are the only container labels that leave this program.
var composeLabels = []string{
	"com.docker.compose.project",
	"com.docker.compose.project.working_dir",
	"com.docker.compose.project.config_files",
}

var (
	reContainerID = regexp.MustCompile(`^[0-9a-f]{12,64}$`)
	reImageID     = regexp.MustCompile(`^(sha256:)?[0-9a-f]{64}$`)
	reDigest      = regexp.MustCompile(`^[^\s@]{1,255}@sha256:[0-9a-f]{64}$`)
)

const maxSymlinkDepth = 3

type container struct {
	ID      string            `json:"id"`
	Name    string            `json:"name"`
	Image   string            `json:"image"`
	ImageID string            `json:"image_id"`
	State   string            `json:"state"`
	Labels  map[string]string `json:"labels"`
}

type server struct {
	docker   *http.Client
	maxBytes int64
	sem      chan struct{}
}

func newServer(dockerSock string, maxBytes int64) *server {
	d := &net.Dialer{Timeout: 5 * time.Second}
	return &server{
		docker: &http.Client{
			Timeout: 90 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return d.DialContext(ctx, "unix", dockerSock)
				},
				DisableKeepAlives: true,
			},
		},
		maxBytes: maxBytes,
		sem:      make(chan struct{}, 4),
	}
}

// These map to fixed short answers. Every other error becomes a generic 502.
var (
	errNotFound    = errors.New("not found")
	errTooBig      = errors.New("too large")
	errUnsupported = errors.New("unsupported entry")
)

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		fail(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		fail(w, http.StatusServiceUnavailable, "busy")
		return
	}
	p := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	switch {
	case len(p) == 2 && p[0] == "v1" && p[1] == "containers":
		s.handleContainers(w, r)
	case len(p) == 4 && p[0] == "v1" && p[1] == "images" && p[3] == "repodigests":
		s.handleDigests(w, r, p[2])
	case len(p) == 4 && p[0] == "v1" && p[1] == "containers" && p[3] == "files":
		s.handleFiles(w, r, p[2])
	default:
		fail(w, http.StatusNotFound, "not found")
	}
}

func fail(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// failErr logs the real error to stderr and sends a short generic answer.
func failErr(w http.ResponseWriter, what string, err error) {
	switch {
	case errors.Is(err, errNotFound):
		fail(w, http.StatusNotFound, "not found")
	case errors.Is(err, errTooBig):
		fail(w, http.StatusRequestEntityTooLarge, "too large")
	case errors.Is(err, errUnsupported):
		fail(w, http.StatusUnprocessableEntity, "unsupported entry")
	default:
		log.Printf("%s: %v", what, err)
		fail(w, http.StatusBadGateway, "docker error")
	}
}

// dockerGet sends one GET to Docker. The caller reads and closes the body of a 200 answer.
// A Docker error body is never read.
func (s *server) dockerGet(ctx context.Context, p string, q url.Values) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+p+"?"+q.Encode(), nil) // #nosec G704 -- fixed host "docker" on the unix socket; ids and paths are validated by the callers
	if err != nil {
		return nil, err
	}
	resp, err := s.docker.Do(req) // #nosec G704 -- same request, built above
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		_ = resp.Body.Close()
		return nil, errNotFound
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("docker %s answered %d", p, resp.StatusCode)
	}
	return resp, nil
}

func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

func (s *server) listContainers(ctx context.Context) ([]container, error) {
	resp, err := s.dockerGet(ctx, "/containers/json", url.Values{"all": {"1"}})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var raw []struct {
		ID      string
		Names   []string
		Image   string
		ImageID string
		State   string
		Labels  map[string]string
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&raw); err != nil {
		return nil, err
	}
	out := make([]container, 0, len(raw))
	for _, c := range raw {
		name := ""
		if len(c.Names) > 0 {
			name = strings.TrimPrefix(c.Names[0], "/")
		}
		labels := map[string]string{}
		for _, k := range composeLabels {
			if v, ok := c.Labels[k]; ok {
				labels[k] = v
			}
		}
		out = append(out, container{c.ID, name, s.configImage(ctx, c.ID, c.Image), c.ImageID, c.State, labels})
	}
	return out, nil
}

func (s *server) handleContainers(w http.ResponseWriter, r *http.Request) {
	list, err := s.listContainers(r.Context())
	if err != nil {
		failErr(w, "container list", err)
		return
	}
	if r.URL.Query().Get("format") == "tsv" {
		// US (0x1f) separated: id name image image_id state project working_dir config_files
		var b bytes.Buffer
		for _, c := range list {
			f := []string{c.ID, c.Name, c.Image, c.ImageID, c.State}
			for _, k := range composeLabels {
				f = append(f, c.Labels[k])
			}
			for i := range f {
				f[i] = clean(f[i])
			}
			b.WriteString(strings.Join(f, "\x1f") + "\n")
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write(b.Bytes())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(list)
}

func (s *server) handleDigests(w http.ResponseWriter, r *http.Request, id string) {
	if !reImageID.MatchString(id) {
		fail(w, http.StatusBadRequest, "bad image id")
		return
	}
	resp, err := s.dockerGet(r.Context(), "/images/"+id+"/json", url.Values{})
	if err != nil {
		failErr(w, "image inspect", err)
		return
	}
	defer resp.Body.Close()
	var raw struct{ RepoDigests []string }
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&raw); err != nil {
		failErr(w, "image inspect", err)
		return
	}
	out := []string{}
	for _, d := range raw.RepoDigests {
		if reDigest.MatchString(d) {
			out = append(out, d)
		}
	}
	if r.URL.Query().Get("format") == "text" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		for _, d := range out {
			fmt.Fprintln(w, d)
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func (s *server) handleFiles(w http.ResponseWriter, r *http.Request, id string) {
	p := r.URL.Query().Get("path")
	if !reContainerID.MatchString(id) || !allowedPaths[p] {
		fail(w, http.StatusBadRequest, "bad request")
		return
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	var total int64
	if err := s.copyOut(r.Context(), tw, id, p, p, &total, 0); err != nil {
		failErr(w, "archive", err)
		return
	}
	if err := tw.Close(); err != nil {
		failErr(w, "archive", err)
		return
	}
	w.Header().Set("Content-Type", "application/x-tar")
	_, _ = w.Write(buf.Bytes())
}

// copyOut fetches <src> from the container and writes its regular files and directories to tw,
// named like Docker names them: the base name of <dst> first (as docker cp does). A symlink at <src> is followed only when its target is in the allowlist.
// A link or other special entry inside a directory is refused.
func (s *server) copyOut(ctx context.Context, tw *tar.Writer, id, src, dst string, total *int64, depth int) error {
	resp, err := s.dockerGet(ctx, "/containers/"+id+"/archive", url.Values{"path": {src}})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	tr := tar.NewReader(resp.Body)
	base := path.Base(src)
	first := true
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if first && h.Typeflag == tar.TypeSymlink {
			t := h.Linkname
			if !path.IsAbs(t) {
				t = path.Join(path.Dir(src), t) // #nosec G305 -- the joined path must be in allowedPaths below
			}
			t = path.Clean(t)
			if !allowedPaths[t] || depth >= maxSymlinkDepth {
				return errNotFound
			}
			return s.copyOut(ctx, tw, id, t, dst, total, depth+1)
		}
		first = false
		name := path.Clean(h.Name)
		if name != base && !strings.HasPrefix(name, base+"/") {
			return errUnsupported
		}
		hdr := &tar.Header{Name: path.Base(dst) + strings.TrimPrefix(name, base), Mode: 0o644, ModTime: time.Unix(0, 0)}
		switch h.Typeflag {
		case tar.TypeReg:
			if h.Size < 0 || *total+h.Size > s.maxBytes {
				return errTooBig
			}
			*total += h.Size
			hdr.Typeflag, hdr.Size = tar.TypeReg, h.Size
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			if _, err := io.CopyN(tw, tr, h.Size); err != nil {
				return err
			}
		case tar.TypeDir:
			hdr.Typeflag, hdr.Mode = tar.TypeDir, 0o755
			hdr.Name += "/"
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
		default:
			return errUnsupported
		}
	}
}

// listener returns the systemd socket (LISTEN_FDS) or, for tests, a new socket at path.
func listener(path string) (net.Listener, error) {
	if path != "" {
		_ = os.Remove(path)
		l, err := net.Listen("unix", path)
		if err == nil {
			err = os.Chmod(path, 0o600)
		}
		return l, err
	}
	n, _ := strconv.Atoi(os.Getenv("LISTEN_FDS"))
	pid, _ := strconv.Atoi(os.Getenv("LISTEN_PID"))
	if n != 1 || pid != os.Getpid() {
		return nil, errors.New("no socket from systemd: start it from pw-docker-info.socket, or use -listen")
	}
	os.Unsetenv("LISTEN_FDS")
	os.Unsetenv("LISTEN_PID")
	f := os.NewFile(3, "systemd-socket")
	defer f.Close()
	return net.FileListener(f)
}

func main() {
	dockerSock := flag.String("docker", "/var/run/docker.sock", "Docker socket")
	listen := flag.String("listen", "", "unix socket path to create (default: the socket from systemd)")
	maxBytes := flag.Int64("max-bytes", 64<<20, "limit for the file bytes of one answer")
	flag.Parse()
	l, err := listener(*listen)
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{Handler: newServer(*dockerSock, *maxBytes), ReadHeaderTimeout: 10 * time.Second, WriteTimeout: 120 * time.Second}
	log.Fatal(srv.Serve(l))
}

// configImage returns the image reference the container was created with (Config.Image), as
// "docker inspect" shows it. The list API replaces it with the image ID when the tag has moved
// to a newer image. The inspect answer holds the environment variables (secrets): it is decoded
// into a struct with this one field, so nothing else is kept. On any error the list value stays.
func (s *server) configImage(ctx context.Context, id, listed string) string {
	if !reContainerID.MatchString(id) {
		return listed
	}
	resp, err := s.dockerGet(ctx, "/containers/"+id+"/json", url.Values{})
	if err != nil {
		return listed
	}
	defer resp.Body.Close()
	var raw struct{ Config struct{ Image string } }
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&raw); err != nil || raw.Config.Image == "" {
		return listed
	}
	return raw.Config.Image
}
