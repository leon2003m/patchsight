package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"hash/maphash"
	"slices"
	"strings"
)

// A container finding is "image finding x container" (migration 0049): the
// containers that run a digest are its edges, and every container read starts
// from the edges in scope. The scope is applied here, on containers, with the
// tenant taken from hosts only. A digest without an in-scope edge has
// multiplicity zero and contributes nothing.

// scopedEdgesSQL is the read of scopedEdges; the container pair counts name it as a dependency too.
var scopedEdgesSQL = `SELECT c.image_digest,c.host,c.name,c.scan_ref FROM containers c JOIN image_scans s ON s.digest=c.image_digest AND s.ok=1
WHERE c.ref_ok=1 AND (?1='' OR c.host=?1) AND (?2='' OR c.host IN (SELECT value FROM json_each(?2))) AND ` + hostScopeSQL("c.host", "?3") + `
 AND (?4='' OR c.host IN (SELECT value FROM json_each(?4))) ORDER BY c.host,c.name`

// ctrRef is one container of an edge.
type ctrRef struct{ host, name, repo string }

// scopedEdges lists, for the host and scope conditions of f (and the given
// hosts when not nil), the containers that have a scan reference on a digest
// whose last scan succeeded, per digest ordered by host and name. An empty
// scope matches nothing.
func (s *Store) scopedEdges(ctx context.Context, f CombinedFilter, hosts []string) (map[string][]ctrRef, error) {
	if hosts == nil {
		if e, ok := f.cache.getEdges(); ok {
			return e, nil
		}
	}
	_, a9 := f.where(false)
	hj := ""
	if hosts != nil {
		b, _ := json.Marshal(slices.Sorted(slices.Values(hosts))) // a fixed order: the text is part of the key of a kept read
		hj = string(b)
	}
	type row struct{ digest, host, name, ref string }
	rs, err := queryAllMemo(ctx, s, scopedEdgesSQL,
		func(r *sql.Rows, c *row) error { return r.Scan(&c.digest, &c.host, &c.name, &c.ref) }, a9[0], a9[7], a9[8], hj)
	out := map[string][]ctrRef{}
	for _, c := range rs {
		out[c.digest] = append(out[c.digest], ctrRef{c.host, c.name, ImageRepoOfScanRef(c.ref)})
	}
	if hosts == nil && err == nil {
		f.cache.setEdges(out)
	}
	return out, err
}

// containerHostsByDigest lists, for the host and scope conditions of f, the
// hosts of the containers that have a successful image scan, per digest (a host
// appears once per container).
func (s *Store) containerHostsByDigest(ctx context.Context, f CombinedFilter) (map[string][]string, error) {
	es, err := s.scopedEdges(ctx, f, nil)
	out := make(map[string][]string, len(es))
	for d, cs := range es {
		hs := make([]string, len(cs))
		for i, c := range cs {
			hs[i] = c.host
		}
		out[d] = hs
	}
	return out, err
}

// containerPairCounts counts, per (CVE, host) of the given pairs, the container
// findings of the filter in their base state: per digest the matching image
// findings of the CVE, times the containers of the host on the digest.
func (s *Store) containerPairCounts(ctx context.Context, f CombinedFilter, pairs [][2]string) (map[[2]string]int, error) {
	out := map[[2]string]int{}
	if f.Fix == FixParked || len(pairs) == 0 {
		return out, nil
	}
	// The counts depend on the stored tables, the query text, the filter values and the pairs (the edges follow
	// from the filter and the hosts of the pairs). The result per pair is kept until a commit writes one of the
	// tables of the read or of the edges (the image side, section 22), so that a repeated request neither builds the
	// combinations (12,000 of them with 1,100 exception CVEs) nor the sets of the pairs again. The caller reads the map only.
	_, a9 := f.where(false)
	q := `SELECT i.vuln_id,i.digest,COUNT(*) FROM json_each(?11) j CROSS JOIN image_findings i ON i.digest=json_extract(j.value,'$.d') AND i.vuln_id=json_extract(j.value,'$.v') WHERE` +
		imageWhereFor(f.CVE, f.candQuery()) + imageConds(f) + ` GROUP BY 1,2`
	key := fmt.Sprintf("pairs\x00%s\x00%v\x00%s\x00%s", q, a9, f.CVE+"\x00"+f.Query, pairsDigest(pairs))
	return memoTables(ctx, s, key, []string{q, scopedEdgesSQL}, func() (map[[2]string]int, error) {
		res := map[[2]string]int{}
		hostSet := map[string]bool{}
		for _, p := range pairs {
			hostSet[p[1]] = true
		}
		edges, err := s.scopedEdges(ctx, f, setKeys(hostSet))
		if err != nil || len(edges) == 0 {
			return res, err
		}
		var rs []vdCount
		if cimg, ok := f.cache.getImg(); ok {
			// the image rows of the request are read already (every digest in scope, the
			// row filters applied): sum the rows of these CVEs that pass the tier and fix filters
			vulnSet := map[string]bool{}
			for _, p := range pairs {
				vulnSet[p[0]] = true
			}
			for _, r := range cimg {
				if vulnSet[r.v] && edges[r.digest] != nil && f.rowOK(r.tier, r.hf, 0) {
					rs = append(rs, vdCount{r.v, r.digest, r.n})
				}
			}
		} else {
			// Only the (CVE, digest) combinations that a wanted pair reaches are read, each through the primary
			// key (digest, vuln_id). Reading every digest of the hosts for every CVE of the pairs walked the
			// rows of each such CVE in all images (0.8 s with 1,100 exception CVEs on 500 hosts at 1.5M findings).
			cj, _ := json.Marshal(combosOf(edges, pairs))
			if rs, err = s.vdCounts(ctx, q, imageJSONArgs(a9, f, string(cj))); err != nil {
				return nil, err
			}
		}
		return s.pairCountsOf(rs, edges, pairs, res), nil
	})
}

// vdCounts runs a read that gives the number of image findings for each CVE and digest.
func (s *Store) vdCounts(ctx context.Context, q string, args []any) ([]vdCount, error) {
	return queryAll(ctx, s.q(), q, func(r *sql.Rows, x *vdCount) error { return r.Scan(&x.v, &x.digest, &x.n) }, args...)
}

// pairsSeeds seed the two hashes of pairsDigest.
var pairsSeeds = [2]maphash.Seed{maphash.MakeSeed(), maphash.MakeSeed()}

// pairsDigest is a digest of the set of pairs that does not depend on their order (the sum of two hashes
// of each pair): the key of a kept result.
func pairsDigest(pairs [][2]string) string {
	var h [2]uint64
	var mh [2]maphash.Hash
	mh[0].SetSeed(pairsSeeds[0])
	mh[1].SetSeed(pairsSeeds[1])
	for _, p := range pairs {
		for i := range mh {
			mh[i].Reset()
			_, _ = mh[i].WriteString(p[0])
			_ = mh[i].WriteByte(0)
			_, _ = mh[i].WriteString(p[1])
			h[i] += mh[i].Sum64()
		}
	}
	return fmt.Sprintf("%d:%x:%x", len(pairs), h[0], h[1])
}

// combosOf lists the (CVE, digest) combinations that the pairs reach: the CVE of a pair with each digest
// that a container of the host of the pair runs.
func combosOf(edges map[string][]ctrRef, pairs [][2]string) []map[string]string {
	byHost := map[string][]string{}
	for d, cs := range edges {
		seen := map[string]bool{}
		for _, c := range cs {
			if !seen[c.host] {
				seen[c.host] = true
				byHost[c.host] = append(byHost[c.host], d)
			}
		}
	}
	type vd struct{ v, d string }
	done := map[vd]bool{}
	var out []map[string]string
	for _, p := range pairs {
		for _, d := range byHost[p[1]] {
			if k := (vd{p[0], d}); !done[k] {
				done[k] = true
				out = append(out, map[string]string{"v": p[0], "d": d})
			}
		}
	}
	// a fixed order, so that the same pairs give the same query text (the result is kept by it)
	slices.SortFunc(out, func(a, b map[string]string) int {
		return cmp.Or(strings.Compare(a["v"], b["v"]), strings.Compare(a["d"], b["d"]))
	})
	return out
}

// vdCount is the number of image findings of one CVE in one digest.
type vdCount struct {
	v, digest string
	n         int
}

// pairCountsOf adds the finding counts of rs (per CVE and digest) to out, for every
// wanted (CVE, host) pair, once per container of the host that runs the digest.
func (s *Store) pairCountsOf(rs []vdCount, edges map[string][]ctrRef, pairs [][2]string, out map[[2]string]int) map[[2]string]int {
	want := map[[2]string]bool{}
	for _, p := range pairs {
		want[p] = true
	}
	for _, r := range rs {
		for _, c := range edges[r.digest] {
			if k := [2]string{r.v, c.host}; want[k] {
				out[k] += r.n
			}
		}
	}
	return out
}

func setKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
