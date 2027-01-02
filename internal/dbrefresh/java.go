package dbrefresh

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"patchsight/internal/runutil"
	"patchsight/internal/vuln"
)

// sourceName is a small file next to the Java DB. It records which remote artifact the DB came
// from, so the next run can see without a download that the remote did not change. It lives
// inside java-db/, so the atomic swap replaces it together with the DB.
const sourceName = "patchsight-source.json"

// source is the content of sourceName.
type source struct {
	Repository string    `json:"repository"`
	Digest     string    `json:"digest"`    // manifest (descriptor) digest from the registry, not the archive digest
	UpdatedAt  time.Time `json:"updatedAt"` // UpdatedAt of the DB the digest belongs to
}

func readSource(dir string) (source, bool) {
	f, err := os.Open(filepath.Join(dir, sourceName)) // #nosec G304 -- fixed name in the cache dir
	if err != nil {
		return source{}, false
	}
	defer func() {
		// metadata.json is read-only; the source result is already determined.
		_ = f.Close()
	}()
	var s source
	if err := json.NewDecoder(io.LimitReader(f, vuln.MaxMetadataBytes)).Decode(&s); err != nil {
		return source{}, false
	}
	return s, s.Digest != "" && s.Repository != ""
}

// writeSource writes the record with a temp file and a rename, so a reader never sees half of it.
func writeSource(dir string, s source) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, sourceName+".tmp-")
	if err != nil {
		return err
	}
	_, werr := tmp.Write(append(b, '\n'))
	cerr := tmp.Close()
	if werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(tmp.Name(), filepath.Join(dir, sourceName))
	}
	if werr != nil {
		_ = os.Remove(tmp.Name())
	}
	return werr
}

// NoSpaceError says that the filesystem of the cache dir is too small for a download.
type NoSpaceError struct {
	Name            string // which DB
	Dir             string
	Need, Available uint64 // bytes
}

func (e *NoSpaceError) Error() string {
	return fmt.Sprintf("not enough free space in %s for the %s download: need %d bytes, available %d bytes",
		e.Dir, e.Name, e.Need, e.Available)
}

var freeSpaceFn = runutil.FreeSpace

// spaceNeeded estimates the bytes a download needs while the old DB stays in place: the
// compressed archive, the extracted DB and a margin of 5 % plus 64 MiB. compressed is the layer
// size from the manifest (0 = unknown), installed the size of the current DB file (0 = none).
// The extracted size is not known before the download: the current DB plus 10 % growth is the
// estimate, or twice the archive on a first install. It returns 0 when nothing is known.
func spaceNeeded(compressed, installed int64) uint64 {
	if compressed <= 0 {
		compressed = installed // no manifest: the archive is not larger than the DB
	}
	if compressed <= 0 {
		return 0
	}
	extracted := 2 * compressed
	if installed > 0 {
		extracted = max(installed+installed/10, compressed)
	}
	sum := uint64(compressed) + uint64(extracted)
	return sum + sum/20 + 64<<20
}

func checkSpace(k dbKind, cache string, compressed int64) error {
	var installed int64
	if fi, err := os.Stat(filepath.Join(cache, k.dir, k.file)); err == nil {
		installed = fi.Size()
	}
	need := spaceNeeded(compressed, installed)
	if need == 0 {
		return nil
	}
	avail, err := freeSpaceFn(cache)
	if err != nil {
		// Space measurement is advisory; the download reports an actual shortage.
		return nil //nolint:nilerr
	}
	if avail < need {
		return &NoSpaceError{Name: k.name, Dir: cache, Need: need, Available: avail}
	}
	return nil
}

// downloadedAt reads when Trivy downloaded the DB in dir (zero when unknown).
func downloadedAt(dir string) time.Time {
	f, err := os.Open(filepath.Join(dir, "metadata.json")) // #nosec G304 -- fixed name in the cache dir
	if err != nil {
		return time.Time{}
	}
	defer func() {
		// metadata.json is read-only; the timestamp is best-effort metadata.
		_ = f.Close()
	}()
	var m struct {
		DownloadedAt time.Time `json:"DownloadedAt"`
	}
	_ = json.NewDecoder(io.LimitReader(f, vuln.MaxMetadataBytes)).Decode(&m)
	return m.DownloadedAt
}

// refreshJava refreshes the Java DB. Before any download it reads the remote manifest. The
// download is skipped when the manifest digest is the one the installed DB came from.
func refreshJava(ctx context.Context, o Options, repo string, res *Result) {
	k := kindJava
	live := filepath.Join(o.CacheDir, k.dir)
	cur := currentVersion(o.CacheDir, k)
	res.JavaOld = cur.version()

	cands := defaultJavaRepositories
	if repo != "" {
		cands = []string{repo}
	}
	var rem remote
	var perr error
	for _, c := range cands {
		if rem, perr = probeFn(ctx, o.HTTPClient, c); perr == nil {
			repo = c // download exactly what was probed
			break
		}
	}
	res.JavaProbeErr = perr

	var src *source
	if perr == nil {
		res.JavaDigest = rem.digest
		src = &source{Repository: repo, Digest: rem.digest}
		if cur.present {
			s, recorded := readSource(live)
			if recorded && s.Repository == repo && s.Digest == rem.digest && s.UpdatedAt.Equal(cur.updatedAt) {
				res.JavaNew, res.JavaUnchanged = res.JavaOld, true
				return
			}
			// A DB installed before this record existed: it is the remote artifact when it was
			// built before and downloaded after the artifact was published.
			if !recorded && !rem.created.IsZero() &&
				!cur.updatedAt.After(rem.created) && downloadedAt(live).After(rem.created) {
				src.UpdatedAt = cur.updatedAt
				if err := writeSource(live, *src); err == nil {
					res.JavaNew, res.JavaUnchanged = res.JavaOld, true
					return
				}
			}
		}
	}

	if err := checkSpace(k, o.CacheDir, rem.size); err != nil {
		res.JavaErr = err
		return
	}
	var jargs []string
	if repo != "" {
		jargs = []string{"--java-db-repository", repo}
	}
	res.JavaOld, res.JavaNew, res.JavaChanged, res.JavaErr = refreshOne(ctx, o, k, jargs, src)
}
