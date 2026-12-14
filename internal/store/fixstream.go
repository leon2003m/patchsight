package store

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// The streaming form of FixCandidatesCompact. The host findings are read for a
// few hosts at a time and handed to the caller, which folds them into action rows
// and lets go of them. Memory then follows the size of a batch, not the number of
// findings of the fleet.

const (
	// fixBatchHosts is the number of hosts of one batch.
	fixBatchHosts = 8
	// fixStreamWorkers is the number of batches that are read at the same time.
	fixStreamWorkers = 6
)

// fixStreamCols are the columns of a stream row of the host groups.
const fixStreamCols = `SELECT g.rowid,g.first_seen,g.tier_rank,g.sevrank,g.remote_unauth,g.impact_rank,g.host,g.pkg,g.vuln_id,g.installed,g.ecosystem FROM finding_groups g`

// fetchHosts reads the stream rows of the given hosts.
func (h *hostStream) fetchHosts(ctx context.Context, hosts []string) ([]pageRow, error) {
	if h == nil || h.noRows {
		return nil, nil
	}
	if h.memOK {
		set := make(map[string]bool, len(hosts))
		for _, x := range hosts {
			set[x] = true
		}
		var rows []pageRow
		for i := range h.mem {
			if set[h.mem[i].host] {
				rows = append(rows, h.mem[i])
			}
		}
		return rows, nil
	}
	return h.read(ctx, fixStreamCols+h.where+` AND g.host IN (SELECT value FROM json_each(?14))`, rowArgs(slices.Clone(h.args), 14, jsonNames(hosts)))
}

// readHosts reads the findings of the given hosts in one pass (the stream rows
// and their full columns together, where fetchHosts and hydrateRows read twice).
// direct is false when the stream is held in memory: the caller then takes the two-step way.
func (h *hostStream) readHosts(ctx context.Context, hosts []string, curHost map[[2]string]*Assessment, hint int) (out []ListedFinding, direct bool, err error) {
	if h == nil || h.noRows {
		return nil, true, nil
	}
	if h.memOK {
		return nil, false, nil
	}
	out = make([]ListedFinding, 0, hint)
	rows, err := h.s.q().QueryContext(ctx, `SELECT `+groupCols+` FROM finding_groups g`+h.where+` AND g.host IN (SELECT value FROM json_each(?14))`,
		rowArgs(slices.Clone(h.args), 14, jsonNames(hosts))...)
	if err != nil {
		return nil, true, err
	}
	defer rows.Close()
	var bins string
	for rows.Next() {
		var l ListedFinding
		f := &l.Finding
		if err := rows.Scan(&f.Host, &f.Ecosystem, &f.Pkg, &f.Installed, &f.Path, &f.VulnID, &f.Severity, &f.FixedVersion, &f.Status, &f.Title, &f.URL,
			&f.FirstSeen, &f.LastSeen, &f.AttackVector, &f.PrivRequired, &f.UserInteraction, &f.Impact, &f.RemoteUnauth, &f.SourceName, &f.SourceVersion, &bins, &f.KEV); err != nil {
			return nil, true, err
		}
		f.Binaries = strings.Split(bins, "\n")
		slices.Sort(f.Binaries)
		f.Binaries = slices.Compact(f.Binaries)
		l.Assessment = curHost[[2]string{f.Host, f.VulnID}]
		out = append(out, l)
	}
	return out, true, rows.Err()
}

// streamHosts lists the hosts that have a stream row.
func (h *hostStream) streamHosts(ctx context.Context) ([]string, error) {
	if h == nil || h.noRows {
		return nil, nil
	}
	if h.memOK {
		set := map[string]bool{}
		for i := range h.mem {
			set[h.mem[i].host] = true
		}
		return setKeys(set), nil
	}
	return queryAll(ctx, h.s.q(), `SELECT DISTINCT g.host FROM finding_groups g`+h.where, scanString, h.args...)
}

// FixHostBatches reads the host findings of FixCandidatesCompact for batches of
// hosts and calls yield for each one (from several goroutines at the same time).
// A batch holds the findings of its hosts and every side table of them, and the
// do-now units of all hosts (a small set). The batches together hold exactly the
// host findings of FixCandidatesCompact. It fails with ErrFixTooLarge when the
// fleet has more host findings than FixMaxHostFindings.
func (s *Store) FixHostBatches(ctx context.Context, sc Scope, q FixCandidatesQuery, yield func(FixCandidates) error) error {
	if q.Location == LocContainer {
		return nil
	}
	f := CombinedFilter{FindingFilter: FindingFilter{Host: q.Host, Hosts: q.Hosts}, Location: LocHost, Fix: FixAvailable, Park: true}
	f.scope = sc
	f.setPark(s)
	doNow := map[[3]string]bool{}
	var eg goAll
	eg.Go(func() error {
		ff := CombinedFilter{FindingFilter: FindingFilter{Host: q.Host, Hosts: q.Hosts}, Park: true}
		ff.scope = sc
		ff.setPark(s)
		units, err := s.funnelUnits(ctx, sc, ff)
		for _, u := range units {
			doNow[[3]string{u.Host, u.Ecosystem, u.Package}] = true
		}
		return err
	})
	var (
		x     []pageRow
		hs    *hostStream
		hosts []string
	)
	eg.Go(func() error {
		curHost, err := s.currentAssessments(ctx, sc)
		if err != nil {
			return err
		}
		acc := &combAcc{f: f, out: &CombinedList{Counts: map[string]TierCount{}}}
		if x, _, hs, err = s.hostSide(ctx, f, acc, curHost); err != nil {
			return err
		}
		switch {
		case q.Host != "": // the hosts are known: no need to ask the groups
			hosts = []string{q.Host}
		case q.Hosts != nil:
			hosts = q.Hosts
		default:
			hosts, err = hs.streamHosts(ctx)
		}
		return err
	})
	if err := eg.Wait(); err != nil {
		return err
	}
	curHost, err := s.currentAssessments(ctx, sc)
	if err != nil {
		return err
	}
	xByHost := map[string][]pageRow{}
	set := map[string]bool{}
	for _, h := range hosts {
		set[h] = true
	}
	for _, r := range x {
		xByHost[r.host] = append(xByHost[r.host], r)
		set[r.host] = true
	}
	hosts = setKeys(set)
	sort.Strings(hosts)
	var total, seenRows, seenHosts atomic.Int64 // seen: rows per host so far, to size the next batch
	var wg sync.WaitGroup
	var firstErr error
	var errOnce sync.Once
	fail := func(err error) { errOnce.Do(func() { firstErr = err }) }
	jobs := make(chan []string)
	for w := 0; w < min(fixStreamWorkers, max(1, len(hosts)/fixBatchHosts+1)); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for batch := range jobs {
				if ctx.Err() != nil {
					continue
				}
				fs, direct, err := hs.readHosts(ctx, batch, curHost, int(seenRows.Load()/max(1, seenHosts.Load()))*len(batch)*9/8)
				if err != nil {
					fail(err)
					continue
				}
				var rows []pageRow
				if !direct {
					if rows, err = hs.fetchHosts(ctx, batch); err != nil {
						fail(err)
						continue
					}
				}
				for _, h := range batch {
					rows = append(rows, xByHost[h]...)
				}
				more, err := s.hydrateRows(ctx, sc, rows, curHost, nil)
				if err != nil {
					fail(err)
					continue
				}
				fs = append(fs, more...)
				seenRows.Add(int64(len(fs)))
				seenHosts.Add(int64(len(batch)))
				if n := total.Add(int64(len(fs))); n > int64(FixMaxHostFindings) {
					fail(errTooManyHost(int(n)))
					continue
				}
				if len(fs) == 0 {
					continue
				}
				out := FixCandidates{Findings: fs, DoNow: doNow, Hosts: map[string]*FixHost{}, Containers: map[[2]string]FixContainer{},
					PkgVersions: map[[2]string]string{}, Still: map[string]StillVulnerable{}}
				if err := s.fixFill(ctx, sc, &out); err != nil {
					fail(err)
					continue
				}
				if err := yield(out); err != nil {
					fail(err)
				}
			}
		}()
	}
	for i := 0; i < len(hosts); i += fixBatchHosts {
		jobs <- hosts[i:min(i+fixBatchHosts, len(hosts))]
	}
	close(jobs)
	wg.Wait()
	return firstErr
}

// fixCtrBatchDigests is the number of digests of one batch of the container side.
const fixCtrBatchDigests = 8

// FixContainerBatches is the container side of FixCandidatesCompact, for a few
// digests at a time: yield gets the image findings of the batch (Images), the
// containers that run these digests (Ctrs), and the host data and container
// details of all containers (small, shared by every batch; read only). It fails
// with ErrFixTooLarge past FixMaxImageFindings. yield is called from several
// goroutines at the same time.
func (s *Store) FixContainerBatches(ctx context.Context, sc Scope, q FixCandidatesQuery, yield func(FixCandidates) error) error {
	if q.Location == LocHost {
		return nil
	}
	p, err := s.fixContainerPrep(ctx, sc, q.Host, q.Hosts)
	if err != nil || p == nil {
		return err
	}
	// host data and container details of every container, once
	shared := FixCandidates{DoNow: map[[3]string]bool{}, Hosts: map[string]*FixHost{}, Containers: map[[2]string]FixContainer{},
		PkgVersions: map[[2]string]string{}, Still: map[string]StillVulnerable{}}
	hosts := p.hosts()
	ff := CombinedFilter{FindingFilter: FindingFilter{Host: q.Host, Hosts: q.Hosts}, Park: true}
	ff.scope = sc
	ff.setPark(s)
	if shared.DoNowCtr, err = s.funnelImageCtrs(ctx, sc, ff); err != nil {
		return err
	}
	if err := s.fixHosts(ctx, jsonNames(hosts), &shared); err != nil {
		return err
	}
	cs, err := queryAll(ctx, s.q(), `SELECT host,name,image_ref,image_digest,compose_project,state,compose_working_dir,compose_config_files,stale_since<>''
 FROM containers WHERE host IN (SELECT value FROM json_each(?1))`,
		func(r *sql.Rows, c *FixContainer) error {
			return r.Scan(&c.Host, &c.Name, &c.ImageRef, &c.ImageDigest, &c.ComposeProject, &c.State, &c.ComposeWorkingDir, &c.ComposeConfigFiles, &c.Stale)
		}, jsonNames(hosts))
	if err != nil {
		return err
	}
	for _, c := range cs {
		shared.Containers[[2]string{c.Host, c.Name}] = c
	}
	var total atomic.Int64
	var wg sync.WaitGroup
	var firstErr error
	var errOnce sync.Once
	fail := func(err error) { errOnce.Do(func() { firstErr = err }) }
	jobs := make(chan []string)
	for w := 0; w < min(fixStreamWorkers, max(1, len(p.digests)/fixCtrBatchDigests+1)); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for batch := range jobs {
				if ctx.Err() != nil {
					continue
				}
				images, ctrs, n, err := p.batch(ctx, batch)
				if err != nil {
					fail(err)
					continue
				}
				if t := total.Add(int64(n)); t > int64(FixMaxImageFindings) {
					fail(fmt.Errorf("%w: %d image findings, the limit is %d", ErrFixTooLarge, t, FixMaxImageFindings))
					continue
				}
				if len(ctrs) == 0 {
					continue
				}
				out := shared
				out.Images, out.Ctrs = images, ctrs
				if err := yield(out); err != nil {
					fail(err)
				}
			}
		}()
	}
	for i := 0; i < len(p.digests); i += fixCtrBatchDigests {
		jobs <- p.digests[i:min(i+fixCtrBatchDigests, len(p.digests))]
	}
	close(jobs)
	wg.Wait()
	return firstErr
}

func scanString(r *sql.Rows, s *string) error { return r.Scan(s) }

func errTooManyHost(n int) error {
	return fmt.Errorf("%w: %d host findings, the limit is %d", ErrFixTooLarge, n, FixMaxHostFindings)
}
