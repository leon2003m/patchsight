package store

import (
	"context"
	"database/sql"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The second way to wait for upstream (upstream_wait.go): a scanned image of the same repository with a newer
// version still has the finding, and no such image is without it. It needs no release check. Only OS packages:
// the fix of the distribution exists, but no newer image has taken it up.

var reImageVersion = regexp.MustCompile(`^v?([0-9]{1,9}(?:\.[0-9]{1,9}){1,7})(?:-([0-9A-Za-z._-]+))?$`)

// imageVersion is the version of an image: its numbers without trailing zeros, and the variant of the tag
// ("-alpine3.20" is "alpine"). Images of two variants are not compared.
func imageVersion(v string) (nums []uint64, variant string, ok bool) {
	m := reImageVersion.FindStringSubmatch(v)
	if m == nil {
		return nil, "", false
	}
	for _, p := range strings.Split(m[1], ".") {
		n, err := strconv.ParseUint(p, 10, 64)
		if err != nil {
			return nil, "", false
		}
		nums = append(nums, n)
	}
	for len(nums) > 0 && nums[len(nums)-1] == 0 {
		nums = nums[:len(nums)-1]
	}
	variant = strings.Map(func(r rune) rune {
		if (r >= '0' && r <= '9') || r == '.' {
			return -1
		}
		return r
	}, m[2])
	return nums, variant, true
}

// upstreamRepo is the repository of an image reference, with one spelling for Docker Hub.
func upstreamRepo(ref string) string {
	repo := ImageRepo(ref)
	for _, p := range []string{"docker.io/", "index.docker.io/", "registry-1.docker.io/"} {
		repo = strings.TrimPrefix(repo, p)
	}
	return strings.TrimPrefix(repo, "library/")
}

// imageTag is the tag of an image reference, "" without one.
func imageTag(ref string) string {
	ref, _, _ = strings.Cut(ref, "@")
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		return ref[i+1:]
	}
	return ""
}

type upstreamContainer struct {
	id                          [2]string // host, container
	digest, ref, label, scanRef string
	proven                      bool // ref_ok and a successful scan of the digest
}

// newerImages returns, for every digest with a known newer image of its repository, the digests of those
// images (sorted, joined with spaces). A digest is left out when anything about a newer image is unknown:
// one of them has no proven successful scan, or the release check knows a release above all of them.
// Versions come from the tag, else from the image label. Locally built images are never upstream.
func (s *Store) newerImages(ctx context.Context, mains func() ([]MainSoftware, error)) (map[string]string, error) {
	cs, err := queryAll(ctx, s.db, `SELECT c.host,c.name,c.image_digest,c.image_ref,c.image_version,c.scan_ref,
 c.ref_ok=1 AND EXISTS(SELECT 1 FROM image_scans s WHERE s.digest=c.image_digest AND s.ok=1) FROM containers c WHERE c.image_digest<>''`,
		func(r *sql.Rows, c *upstreamContainer) error {
			return r.Scan(&c.id[0], &c.id[1], &c.digest, &c.ref, &c.label, &c.scanRef, &c.proven)
		})
	if err != nil {
		return nil, err
	}
	type key struct{ repo, variant string }
	type img struct {
		digest string
		nums   []uint64
	}
	local, proven := map[string]bool{}, map[string]bool{}
	for _, c := range cs {
		local[c.digest] = local[c.digest] || strings.HasPrefix(c.scanRef, "local-image/")
		proven[c.digest] = proven[c.digest] || c.proven
	}
	repos := map[key][]img{}
	own := map[string]map[key][]uint64{} // digest -> its highest version per repository
	users := map[string][]upstreamContainer{}
	for _, c := range cs {
		if local[c.digest] {
			continue
		}
		users[c.digest] = append(users[c.digest], c)
		nums, variant, ok := imageVersion(imageTag(c.ref))
		if !ok {
			nums, variant, ok = imageVersion(c.label)
		}
		if !ok {
			continue
		}
		k := key{upstreamRepo(c.ref), variant}
		repos[k] = append(repos[k], img{c.digest, nums})
		if own[c.digest] == nil {
			own[c.digest] = map[key][]uint64{}
		}
		if old, ok := own[c.digest][k]; !ok || slices.Compare(old, nums) < 0 {
			own[c.digest][k] = nums
		}
	}
	out, highest := map[string]string{}, map[string][]uint64{}
	for d, versions := range own {
		var newer []string
		known := true
		for k, v := range versions {
			for _, o := range repos[k] {
				if o.digest == d || slices.Compare(o.nums, v) <= 0 {
					continue
				}
				known = known && proven[o.digest]
				newer = append(newer, o.digest)
				if slices.Compare(highest[d], o.nums) < 0 {
					highest[d] = o.nums
				}
			}
		}
		if !known || len(newer) == 0 {
			continue
		}
		slices.Sort(newer)
		out[d] = strings.Join(slices.Compact(newer), " ")
	}
	if len(out) == 0 {
		return out, nil
	}
	ms, err := mains()
	if err != nil {
		return nil, err
	}
	latest := map[[2]string][]uint64{}
	for _, m := range ms {
		if m.Kind == MainDocker && m.Release != nil {
			if nums, _, ok := imageVersion(m.Release.Latest); ok {
				latest[[2]string{m.Host, m.Ref}] = nums
			}
		}
	}
	for d := range out {
		if slices.ContainsFunc(users[d], func(c upstreamContainer) bool {
			return slices.Compare(latest[c.id], highest[d]) > 0
		}) {
			delete(out, d) // a release that no scanned image has yet: it may hold the fix
		}
	}
	return out, nil
}
