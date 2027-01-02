package store

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
)

// The container side of FixCandidatesCompact. fixContainerFindings gives every
// container its own copy of the findings of its image; a fleet that runs one
// image in many containers then holds the same findings many times. Here the
// findings of an image are read once, in the slim form that list_fix_actions
// needs, and a container only says which of them it does not have (Skip) and
// which findings it has in another state (Extra).

// FixImgFinding is one finding of an image, with what list_fix_actions reads.
type FixImgFinding struct {
	// ID is the row id of the finding; FixCtr.Skip names findings by it.
	ID int64
	// VulnID and Pkg identify the finding, Severity is as stored.
	VulnID, Pkg, Severity string
	// Tier is TierRank of the priority of the finding from its own fields (not the
	// plan tier of a finding that the maintainer VEX statement lowered: a lowered
	// finding is not counted).
	Tier int
	// Lowered: the maintainer VEX statement lowered the finding, unless the
	// container names it in FixCtr.Unlowered.
	Lowered bool
}

// FixCtr is one container with at least one finding.
type FixCtr struct {
	Host, Name, Digest string
	// ImageRef and Project are the container's image reference and compose project.
	ImageRef, Project string
	// Skip are the IDs (sorted) of the findings of the digest that this container
	// does not have in their base state: assessed or lowered by maintainer VEX.
	Skip []int64
	// Unlowered are the IDs of lowered findings of the digest that a human
	// assessment of this container's image overrides: they count as not lowered.
	Unlowered []int64
	// Extra are the exceptions of this container that pass the filters, in their
	// real state (as fixContainerFindings returns them).
	Extra []ListedFinding
}

// fixCtrPrep is what the container side reads once: the containers of the scope
// (edges), their exceptions, and the details of every container. The findings of
// the images are read later, for a few digests at a time (batch).
type fixCtrPrep struct {
	s       *Store
	f       CombinedFilter
	cs      *contSide
	curImg  map[[3]string]*Assessment
	infos   map[[2]string]fixCtrInfo
	skip    map[[2]string][]int64 // per container, the exception pairs (all digests)
	extra   map[[2]string][]ListedFinding
	digests []string // sorted
}

type fixCtrInfo struct{ ref, project string }

// fixContainerPrep reads the container side up to the image findings. It returns
// nil when the scope has no scanned container.
func (s *Store) fixContainerPrep(ctx context.Context, sc Scope, host string, hosts []string) (*fixCtrPrep, error) {
	f := CombinedFilter{FindingFilter: FindingFilter{Host: host, Hosts: hosts}, Location: LocContainer, Fix: FixAvailable, Park: true}
	f.scope = sc
	f.setPark(s)
	curImg, err := s.currentImageAssessments(ctx, sc, host)
	if err != nil {
		return nil, err
	}
	acc := &combAcc{f: f, out: &CombinedList{Counts: map[string]TierCount{}}}
	cs, _, err := s.containerPrep(ctx, f, acc, curImg)
	if err != nil {
		return nil, err
	}
	if len(cs.edges) == 0 {
		return nil, nil //nolint:nilnil // no container edges: nothing to compact, nil is the empty answer
	}
	p := &fixCtrPrep{s: s, f: f, cs: cs, curImg: curImg, infos: map[[2]string]fixCtrInfo{}, skip: map[[2]string][]int64{}, extra: map[[2]string][]ListedFinding{}}
	hostsJ := map[string]bool{}
	for d, cts := range cs.edges {
		p.digests = append(p.digests, d)
		for _, c := range cts {
			hostsJ[c.host] = true
		}
	}
	slices.Sort(p.digests)
	cr, err := queryAll(ctx, s.q(), `SELECT host,name,image_ref,compose_project FROM containers WHERE ref_ok=1 AND host IN (SELECT value FROM json_each(?1))`,
		func(r *sql.Rows, x *[4]string) error { return r.Scan(&x[0], &x[1], &x[2], &x[3]) }, jsonNames(setKeys(hostsJ)))
	if err != nil {
		return nil, err
	}
	for _, c := range cr {
		p.infos[[2]string{c[0], c[1]}] = fixCtrInfo{c[2], c[3]}
	}
	for k := range cs.excl {
		ck := [2]string{k.host, k.cont}
		p.skip[ck] = append(p.skip[ck], k.ifid)
	}
	if len(cs.x) > 0 {
		keys := make([]pairKey, len(cs.x))
		for i, r := range cs.x {
			keys[i] = pairKey{r.host, r.cont, r.ifid}
		}
		ps, err := s.loadPairs(ctx, keys, curImg)
		if err != nil {
			return nil, err
		}
		for i, k := range keys {
			// as hydrateRows: a row that is not the picked one is dropped
			if l := ps[k]; l != nil && l.VulnID == cs.x[i].vuln && l.Pkg == cs.x[i].pkg && l.Installed == cs.x[i].installed {
				ck := [2]string{k.host, k.cont}
				p.extra[ck] = append(p.extra[ck], *l)
			}
		}
	}
	return p, nil
}

// hosts lists the hosts of the containers.
func (p *fixCtrPrep) hosts() []string {
	set := map[string]bool{}
	for _, cts := range p.cs.edges {
		for _, c := range cts {
			set[c.host] = true
		}
	}
	return setKeys(set)
}

// batch reads the findings of the given digests and returns them with the
// containers that run these digests (those that have at least one finding).
func (p *fixCtrPrep) batch(ctx context.Context, digests []string) (map[string][]FixImgFinding, []FixCtr, int, error) {
	s, f, cs := p.s, p.f, p.cs
	_, a9 := f.where(false)
	type irow struct {
		digest string
		f      FixImgFinding
	}
	sevs := map[string]string{} // one string per severity value
	args := cs.rowArgs(append(slices.Clone(a9), f.CVE, "", jsonNames(digests)))
	rs, err := queryAll(ctx, s.q(), `SELECT i.digest,i.rowid,i.pkg,i.vuln_id,i.severity,i.attack_vector,i.priv_required,i.impact,`+s.vexLoweredSQL("i.")+
		` FROM image_findings i WHERE 1=1`+cs.rowSQL()+` AND i.digest IN (SELECT value FROM json_each(?12))`,
		func(r *sql.Rows, x *irow) error {
			var sev, vec, priv, imp string
			if err := r.Scan(&x.digest, &x.f.ID, &x.f.Pkg, &x.f.VulnID, &sev, &vec, &priv, &imp, &x.f.Lowered); err != nil {
				return err
			}
			if v, ok := sevs[sev]; ok {
				sev = v
			} else {
				sevs[sev] = sev
			}
			x.f.Severity = sev
			x.f.Tier = TierRank(Priority(sev, vec, priv, imp))
			return nil
		}, args...)
	if err != nil {
		return nil, nil, 0, err
	}
	images := map[string][]FixImgFinding{}
	inDigest := map[int64]bool{}
	lowered := map[string][]FixImgFinding{} // per digest, the lowered findings (few)
	for i := range rs {
		images[rs[i].digest] = append(images[rs[i].digest], rs[i].f)
		inDigest[rs[i].f.ID] = true
		if rs[i].f.Lowered {
			lowered[rs[i].digest] = append(lowered[rs[i].digest], rs[i].f)
		}
	}
	n := len(rs)
	var ctrs []FixCtr
	for _, d := range digests {
		for _, c := range cs.edges[d] {
			ck := [2]string{c.host, c.name}
			var sk []int64 // the exception pairs that are findings of this digest
			for _, id := range p.skip[ck] {
				if inDigest[id] {
					sk = append(sk, id)
				}
			}
			slices.Sort(sk)
			if len(images[d])-len(sk) <= 0 && len(p.extra[ck]) == 0 {
				continue
			}
			in := p.infos[ck]
			var unl []int64
			if c.repo != "" {
				for _, f := range lowered[d] {
					if vexOverridden(p.curImg[[3]string{c.host, c.repo, f.VulnID}]) {
						unl = append(unl, f.ID)
					}
				}
			}
			ctrs = append(ctrs, FixCtr{Host: c.host, Name: c.name, Digest: d, ImageRef: in.ref, Project: in.project, Skip: sk, Unlowered: unl, Extra: p.extra[ck]})
		}
	}
	return images, ctrs, n, nil
}

// fixContainerCompact reads what fixContainerFindings reads, but returns the
// image findings once per digest and the containers apart from them. The
// findings of a container are Images[c.Digest] without c.Skip, plus c.Extra.
func (s *Store) fixContainerCompact(ctx context.Context, sc Scope, host string, hosts []string) (map[string][]FixImgFinding, []FixCtr, error) {
	p, err := s.fixContainerPrep(ctx, sc, host, hosts)
	if err != nil || p == nil {
		return nil, nil, err
	}
	images, ctrs, n, err := p.batch(ctx, p.digests)
	if err != nil {
		return nil, nil, err
	}
	if n > FixMaxImageFindings {
		return nil, nil, fmt.Errorf("%w: %d image findings, the limit is %d", ErrFixTooLarge, n, FixMaxImageFindings)
	}
	return images, ctrs, nil
}
