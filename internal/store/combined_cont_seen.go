package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"sort"
	"time"
)

// First seen of a container finding.
//
// image_findings has no first_seen: it belongs to a digest, and a digest is not
// what the admin watches. The admin watches a container on a host. So the date
// is derived from the history tables, which already model it (the page derives it
// when it reads a row; container_seen keeps a copy for the "First seen" sort, see
// container_seen.go):
//
//   - container_deploy: which digest a container (host, name) ran, and when.
//   - image_life: when the scanner first showed the CVE in a package of that
//     digest (opened_at).
//
// The key is (host, container name, CVE, package). A container that moves to a
// new digest which still has the same CVE keeps its date: for the admin the
// finding did not just appear. The chain of deployments goes back as long as
// each earlier deployment's digest had the finding too and the deployments
// follow each other (see seenChainGap). A container that was removed and added
// again later starts a new chain: the finding is new for that container.
//
// In one deployment the finding is "seen" from max(deployment start, opened_at):
// not before the container ran the image and not before the scanner knew it.
//
// Baseline: if the oldest deployment of the chain was found by the first
// inventory of the host (from_after = 0), the container was already running when
// recording started. The date is then only the start of recording
// (SeenSinceStart), the finding may be older. Parking does not use this date.

// seenChainGap is the longest gap between two deployments of one container name
// that still counts as the same container. A compose update removes the old
// container and creates the new one within seconds, but an inventory refresh may
// fall between the two. A container missing for longer is a new container.
const seenChainGap = int64(24 * 60 * 60)

// ctrSeenKey is the key of a container finding: host, container name, CVE, package.
type ctrSeenKey struct{ host, cont, vuln, pkg string }

// ctrSeen is the derived first seen of one container finding.
type ctrSeen struct {
	At         int64 // unix seconds
	SinceStart bool  // the container ran before recording started: At is a lower bound
}

// seenRow is one deployment joined with one life of the finding in its digest.
type seenRow struct {
	from, fromAfter int64
	to              *int64
	opened, closed  *int64 // nil: the digest has no life of the finding
}

// containerFirstSeen derives the first seen of the given container findings.
// A deployment without a life of the finding stays in the chain walk (it ends the
// chain). A key without history (history off, container never recorded, no life) is not
// in the result: the caller shows "unknown".
func (s *Store) containerFirstSeen(ctx context.Context, keys []ctrSeenKey) (map[ctrSeenKey]ctrSeen, error) {
	return containerFirstSeenOn(ctx, s.q(), keys)
}

// containerFirstSeenOn is containerFirstSeen on a given connection (the write
// transaction that keeps container_seen, which sees its own history rows).
func containerFirstSeenOn(ctx context.Context, q querier, keys []ctrSeenKey) (map[ctrSeenKey]ctrSeen, error) {
	out := map[ctrSeenKey]ctrSeen{}
	if len(keys) == 0 {
		return out, nil
	}
	arr := make([][4]string, len(keys))
	for i, k := range keys {
		arr[i] = [4]string{k.host, k.cont, k.vuln, k.pkg}
	}
	kj, _ := json.Marshal(arr)
	type row struct {
		idx int
		seenRow
	}
	rs, err := queryAll(ctx, q, `SELECT j.key, d.from_at, d.from_after, d.to_at, il.opened_at, il.closed_at
 FROM json_each(?1) j
 JOIN hist_hosts h ON h.name = json_extract(j.value,'$[0]')
 JOIN container_deploy d ON d.host_id = h.id AND d.container = json_extract(j.value,'$[1]')
 LEFT JOIN image_life il ON il.digest_id = d.digest_id AND il.vuln_id = json_extract(j.value,'$[2]') AND il.pkg = json_extract(j.value,'$[3]')`,
		func(r *sql.Rows, x *row) error {
			var to, opened, closed sql.NullInt64
			if err := r.Scan(&x.idx, &x.from, &x.fromAfter, &to, &opened, &closed); err != nil {
				return err
			}
			x.to, x.opened, x.closed = nullPtr(to), nullPtr(opened), nullPtr(closed)
			return nil
		}, string(kj))
	if err != nil {
		return nil, err
	}
	by := make(map[int][]seenRow, len(keys))
	for _, r := range rs {
		by[r.idx] = append(by[r.idx], r.seenRow)
	}
	for i, k := range keys {
		if v, ok := chainFirstSeen(by[i]); ok {
			out[k] = v
		}
	}
	return out, nil
}

// chainFirstSeen applies the rules above to the rows of one container finding.
// The newest deployment must carry the finding; ok is false if it does not.
func chainFirstSeen(rows []seenRow) (ctrSeen, bool) {
	// one entry per deployment: the life that covers it, the latest opened one
	type dep struct {
		from, fromAfter int64
		to              *int64
		start, opened   int64
		has             bool
	}
	byFrom := map[int64]*dep{}
	for _, r := range rows {
		d := byFrom[r.from]
		if d == nil {
			d = &dep{from: r.from, fromAfter: r.fromAfter, to: r.to}
			byFrom[r.from] = d
		}
		if r.opened == nil {
			continue
		}
		end := histInf
		if r.to != nil {
			end = *r.to
		}
		if *r.opened >= end || (r.closed != nil && *r.closed <= r.from) {
			continue // the life does not overlap this deployment
		}
		if !d.has || *r.opened > d.opened {
			d.start, d.opened, d.has = max(r.from, *r.opened), *r.opened, true
		}
	}
	if len(byFrom) == 0 {
		return ctrSeen{}, false
	}
	deps := make([]*dep, 0, len(byFrom))
	for _, d := range byFrom {
		deps = append(deps, d)
	}
	sort.Slice(deps, func(i, j int) bool { return deps[i].from > deps[j].from })
	if !deps[0].has {
		return ctrSeen{}, false
	}
	first, oldest := deps[0].start, deps[0]
	for j := 1; j < len(deps); j++ {
		d := deps[j]
		if !d.has || d.to == nil || deps[j-1].from-*d.to > seenChainGap {
			break
		}
		first, oldest = min(first, d.start), d
	}
	return ctrSeen{At: first, SinceStart: oldest.fromAfter == 0}, true
}

// seenString renders a unix time like the first_seen column of host findings.
func seenString(at int64) string { return time.Unix(at, 0).UTC().Format(time.RFC3339Nano) }
