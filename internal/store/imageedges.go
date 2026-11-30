package store

import (
	"context"
	"database/sql"
	"encoding/json"
)

// A container finding is "image finding x container" (migration 0049): the
// containers that run a digest are its edges, and every container read starts
// from the edges in scope. The scope is applied here, on containers, with the
// tenant taken from hosts only. A digest without an in-scope edge has
// multiplicity zero and contributes nothing.

// ctrRef is one container of an edge.
type ctrRef struct{ host, name, repo string }

// scopedEdges lists, for the host and scope conditions of f (and the given
// hosts when not nil), the containers that have a scan reference on a digest
// whose last scan succeeded, per digest ordered by host and name. An empty
// scope matches nothing.
func (s *Store) scopedEdges(ctx context.Context, f CombinedFilter, hosts []string) (map[string][]ctrRef, error) {
	if hosts == nil && f.cache != nil && f.cache.edgesOK {
		return f.cache.edges, nil
	}
	_, a9 := f.where(false)
	hj := ""
	if hosts != nil {
		b, _ := json.Marshal(hosts)
		hj = string(b)
	}
	type row struct{ digest, host, name, ref string }
	rs, err := queryAll(ctx, s.q(), `SELECT c.image_digest,c.host,c.name,c.scan_ref FROM containers c JOIN image_scans s ON s.digest=c.image_digest AND s.ok=1
WHERE c.scan_ref<>'' AND (?1='' OR c.host=?1) AND (?2='' OR c.host IN (SELECT value FROM json_each(?2))) AND `+hostScopeSQL("c.host", "?3")+`
 AND (?4='' OR c.host IN (SELECT value FROM json_each(?4))) ORDER BY c.host,c.name`,
		func(r *sql.Rows, c *row) error { return r.Scan(&c.digest, &c.host, &c.name, &c.ref) }, a9[0], a9[7], a9[8], hj)
	out := map[string][]ctrRef{}
	for _, c := range rs {
		out[c.digest] = append(out[c.digest], ctrRef{c.host, c.name, ImageRepoOfScanRef(c.ref)})
	}
	if hosts == nil && f.cache != nil && err == nil {
		f.cache.edges, f.cache.edgesOK = out, true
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
	hostSet := map[string]bool{}
	vulnSet := map[string]bool{}
	for _, p := range pairs {
		vulnSet[p[0]] = true
		hostSet[p[1]] = true
	}
	hosts, vulns := setKeys(hostSet), setKeys(vulnSet)
	edges, err := s.scopedEdges(ctx, f, hosts)
	if err != nil || len(edges) == 0 {
		return out, err
	}
	var rs []vdCount
	if f.cache != nil && f.cache.imgOK {
		// the image rows of the request are read already (every digest in scope, the
		// row filters applied): sum the rows of these CVEs that pass the tier and fix filters
		for _, r := range f.cache.img {
			if vulnSet[r.v] && edges[r.digest] != nil && f.rowOK(r.tier, r.hf, 0) {
				rs = append(rs, vdCount{r.v, r.digest, r.n})
			}
		}
		return s.pairCountsOf(rs, edges, pairs, out), nil
	}
	vj, _ := json.Marshal(vulns)
	_, a9 := f.where(false)
	rs, err = queryAll(ctx, s.q(), `SELECT i.vuln_id,i.digest,COUNT(*) FROM image_findings i WHERE`+imageWhereFor(f.CVE, f.Query)+imageConds(f)+
		` AND i.vuln_id IN (SELECT value FROM json_each(?11)) AND i.digest IN (SELECT value FROM json_each(?12)) GROUP BY 1,2`,
		func(r *sql.Rows, x *vdCount) error { return r.Scan(&x.v, &x.digest, &x.n) }, searchArgs(append(a9, f.CVE, string(vj), digestsOfEdges(edges)), f.Query)...)
	if err != nil {
		return nil, err
	}
	return s.pairCountsOf(rs, edges, pairs, out), nil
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

func digestsOfEdges(m map[string][]ctrRef) string {
	ds := make([]string, 0, len(m))
	for d := range m {
		ds = append(ds, d)
	}
	j, _ := json.Marshal(ds)
	return string(j)
}
