package dbrefresh

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	ggcr "github.com/google/go-containerregistry/pkg/v1/remote"
)

const (
	probeTimeout     = 30 * time.Second
	maxManifestBytes = 1 << 20
)

// defaultJavaRepositories are tried in this order when no Java DB repository is configured.
// It is the order Trivy itself uses.
var defaultJavaRepositories = []string{
	"mirror.gcr.io/aquasec/trivy-java-db:1",
	"ghcr.io/aquasecurity/trivy-java-db:1",
}

// remote describes the artifact a repository reference points to right now.
type remote struct {
	digest  string    // "sha256:<hex>": the manifest's descriptor digest as the library reports it
	size    int64     // sum of the layer sizes (the compressed download)
	created time.Time // org.opencontainers.image.created, zero when absent
}

// probeFn reads the remote manifest. Tests replace it.
var probeFn = probeRemote

// probeRemote fetches only the OCI manifest of ref (a few hundred bytes), never a blob. The
// registry protocol, including the anonymous pull token a registry may ask for, is done by
// go-containerregistry with authn.Anonymous: no credentials are read or sent (no keychain, no
// docker config). A registry that needs a login makes the probe fail, and the caller then
// downloads through trivy as before. Only https registries are asked.
func probeRemote(ctx context.Context, client *http.Client, ref string) (remote, error) {
	host, repo, tag, err := parseRef(ref)
	if err != nil {
		return remote{}, err
	}
	sep := ":"
	if strings.HasPrefix(tag, "sha256:") {
		sep = "@"
	}
	// StrictValidation: no defaults for registry or tag. The library would fall back to plain
	// http for localhost and private addresses; the transport below refuses everything that
	// is not https.
	r, err := name.ParseReference(host+"/"+repo+sep+tag, name.StrictValidation)
	if err != nil {
		return remote{}, fmt.Errorf("unsupported repository reference %q", ref)
	}
	var rt http.RoundTripper = http.DefaultTransport
	if client != nil && client.Transport != nil {
		rt = client.Transport
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()

	desc, err := ggcr.Get(r, ggcr.WithAuth(authn.Anonymous), ggcr.WithContext(ctx),
		ggcr.WithTransport(httpsOnly{rt}), ggcr.WithRetryBackoff(ggcr.Backoff{Steps: 1}))
	if err != nil {
		return remote{}, fmt.Errorf("registry %s: manifest of %s: %w", host, repo, err)
	}
	if len(desc.Manifest) > maxManifestBytes {
		return remote{}, fmt.Errorf("registry %s: manifest is too large", host)
	}
	var m struct {
		Layers []struct {
			Size int64 `json:"size"`
		} `json:"layers"`
		Annotations map[string]string `json:"annotations"`
	}
	if err := json.Unmarshal(desc.Manifest, &m); err != nil {
		return remote{}, fmt.Errorf("registry %s: manifest: %w", host, err)
	}
	if len(m.Layers) == 0 {
		return remote{}, fmt.Errorf("registry %s: manifest of %s:%s has no layers", host, repo, tag)
	}
	// The digest is the descriptor digest the library reports for the manifest (it checks it
	// against the body). It names the manifest, not the DB archive inside it.
	out := remote{digest: desc.Digest.String()}
	for _, l := range m.Layers {
		if l.Size < 0 {
			return remote{}, fmt.Errorf("registry %s: manifest has a negative layer size", host)
		}
		out.size += l.Size
	}
	if t, err := time.Parse(time.RFC3339, m.Annotations["org.opencontainers.image.created"]); err == nil {
		out.created = t
	}
	return out, nil
}

// httpsOnly refuses every request that is not https, also one the registry redirects to.
type httpsOnly struct{ rt http.RoundTripper }

func (h httpsOnly) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" {
		return nil, fmt.Errorf("refused %s request to %s: https only", req.URL.Scheme, req.URL.Host)
	}
	return h.rt.RoundTrip(req)
}

var (
	refHost = regexp.MustCompile(`^[A-Za-z0-9.-]+(:[0-9]+)?$`)
	refRepo = regexp.MustCompile(`^[a-z0-9]+([._-]+[a-z0-9]+)*(/[a-z0-9]+([._-]+[a-z0-9]+)*)*$`)
	refTag  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
	refDig  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// parseRef splits "host[:port]/path/name[:tag|@digest]". The host is mandatory (no Docker Hub
// short names); the tag defaults to "latest".
func parseRef(ref string) (host, repo, tag string, err error) {
	bad := fmt.Errorf("unsupported repository reference %q", ref)
	host, rest, ok := strings.Cut(ref, "/")
	if !ok || !refHost.MatchString(host) || !(strings.ContainsAny(host, ".:") || host == "localhost") {
		return "", "", "", bad
	}
	tag = "latest"
	if name, dig, ok := strings.Cut(rest, "@"); ok {
		if !refDig.MatchString(dig) {
			return "", "", "", bad
		}
		if i := strings.LastIndex(name, ":"); i >= 0 {
			name = name[:i]
		}
		rest, tag = name, dig
	} else if i := strings.LastIndex(rest, ":"); i >= 0 {
		rest, tag = rest[:i], rest[i+1:]
		if !refTag.MatchString(tag) {
			return "", "", "", bad
		}
	}
	if !refRepo.MatchString(rest) {
		return "", "", "", bad
	}
	return host, rest, tag, nil
}
