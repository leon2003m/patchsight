package scalegen

// SeedProposals gives every host of a built fleet a proposal history like a
// running install has after some months: closed proposals (verified fixed,
// failed, superseded), approvals with their tasks, retries, rollouts that are
// still in progress, assessments and MCP feedback. It uses the real write paths
// (SyncProposals, the approval functions, SaveScan, AssessScoped), so rank rows,
// events, audit entries and the proposal_list copy are exactly what the program
// writes. Build already made one open proposal per host; the rounds below
// move it through its life, round by round, with a clock that runs from
// Rounds*period ago to now.
//
// The findings of every host end as they were before the rounds (the last round
// restores the full scan), so Meta and the measurements stay valid.

import (
	"context"
	"fmt"
	"math/rand"
	"time"

	"patchsight/internal/store"
)

// hostPlanFindings is what SeedProposals needs of a host: its name and the scan
// that Build saved.
type hostPlanFindings struct {
	name string
	fs   []store.Finding
}

const seedActor = "scale-admin@example.org"

// fixable reports whether a finding can be part of a proposal (the rule of the
// store: os ecosystem with a fixed version).
func fixable(f store.Finding) bool {
	return f.FixedVersion != "" && (f.Ecosystem == "" || f.Ecosystem == store.EcoOS)
}

// withoutFixable returns fs minus a fraction frac of its fixable findings (1 = all of them).
func withoutFixable(fs []store.Finding, frac float64, r *rand.Rand) []store.Finding {
	out := make([]store.Finding, 0, len(fs))
	for _, f := range fs {
		if fixable(f) && (frac >= 1 || r.Float64() < frac) {
			continue
		}
		out = append(out, f)
	}
	return out
}

// seedClock is the fake clock of the seeding; it only moves forward.
type seedClock struct{ t time.Time }

func (c *seedClock) now() time.Time { return c.t }
func (c *seedClock) add(d time.Duration) {
	c.t = c.t.Add(d)
}

type seeder struct {
	st   *store.Store
	clk  *seedClock
	r    *rand.Rand
	scan int
	// Proposals and approvals by outcome, for the log line.
	counts map[string]int
}

func (s *seeder) save(ctx context.Context, host string, fs []store.Finding) error {
	s.scan++
	return s.st.SaveScan(ctx, host, fmt.Sprintf("seed%d", s.scan), "db1", fs)
}

func (s *seeder) openOf(ctx context.Context, host string) (store.Proposal, bool, error) {
	ps, err := s.st.ListOpenProposalsHostScoped(ctx, store.AllScope, host)
	if err != nil || len(ps) == 0 {
		return store.Proposal{}, false, err
	}
	return ps[len(ps)-1], true, nil
}

// approve approves the open proposal of the host; returns the approval id.
func (s *seeder) approve(ctx context.Context, host string, p store.Proposal) (int64, error) {
	s.clk.add(time.Duration(1+s.r.Intn(600)) * time.Second)
	id, err := s.st.CreateProposalApproval(ctx, seedActor, p.ID, host, p.Template, fmt.Sprintf(`{"host":%q}`, host))
	if err == nil {
		s.counts["approvals"]++
	}
	return id, err
}

func (s *seeder) start(ctx context.Context, id int64) error {
	s.clk.add(time.Duration(5+s.r.Intn(60)) * time.Second)
	return s.st.FinishApproval(ctx, seedActor, id, "started", 1000+int(id), "")
}

func (s *seeder) succeed(ctx context.Context, id int64) error {
	s.clk.add(time.Duration(2+s.r.Intn(20)) * time.Minute)
	return s.st.FinishApproval(ctx, "system", id, "success", 1000+int(id), "")
}

// SeedProposals runs rounds proposal rounds over the hosts (rounds <= 0 does nothing).
// It also adds assessments (a few per host) and MCP feedback on part of the proposals.
func SeedProposals(ctx context.Context, st *store.Store, hosts []hostPlanFindings, rounds int, seed int64, logf func(string, ...any)) (map[string]int, error) {
	if rounds <= 0 || len(hosts) == 0 {
		return nil, nil //nolint:nilnil // no requested proposal rounds means no proposal data.
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	t0 := time.Now()
	end := time.Now()
	period := 90 * 24 * time.Hour / time.Duration(rounds+1)
	s := &seeder{st: st, clk: &seedClock{t: end.Add(-time.Duration(rounds+1) * period)}, r: rand.New(rand.NewSource(seed + 501)), counts: map[string]int{}} // #nosec G404 -- reproducible fixture
	st.SetClock(s.clk.now)
	defer st.SetClock(time.Now)

	// the findings of a host must hold fixable ones, or there is no proposal to move
	var active []hostPlanFindings
	for _, h := range hosts {
		for _, f := range h.fs {
			if fixable(f) {
				active = append(active, h)
				break
			}
		}
	}
	for round := 0; round < rounds; round++ {
		s.clk.t = end.Add(-time.Duration(rounds+1-round) * period)
		for _, h := range active {
			s.clk.add(time.Duration(10+s.r.Intn(120)) * time.Second)
			if err := s.round(ctx, h, round == rounds-1); err != nil {
				return nil, fmt.Errorf("proposal round %d of %s: %w", round, h.name, err)
			}
		}
	}
	// The end states of the last round that need time to pass.
	s.clk.t = end.Add(-4 * 24 * time.Hour)
	if err := s.finishRollouts(ctx, active); err != nil {
		return nil, err
	}
	if err := s.assessAndFeedback(ctx, active); err != nil {
		return nil, err
	}
	logf("proposals: %d approvals, %v, in %v", s.counts["approvals"], s.counts, time.Since(t0).Round(time.Millisecond))
	return s.counts, nil
}

// round moves the proposal of one host on by one step. In the last round the host's full
// scan is restored first, and the proposal ends in a mix of states.
func (s *seeder) round(ctx context.Context, h hostPlanFindings, last bool) error {
	if last {
		return s.lastRound(ctx, h)
	}
	p, ok, err := s.openOf(ctx, h.name)
	if err != nil {
		return err
	}
	if !ok {
		// nothing open (a still_vulnerable end of an earlier round cannot happen before the last one)
		if err := s.save(ctx, h.name, h.fs); err != nil {
			return err
		}
		return s.st.SyncProposals(ctx, h.name, "")
	}
	switch x := s.r.Float64(); {
	case x < 0.50: // approved, ran, fixed: verified by a newer package list; later findings come back in part
		id, err := s.approve(ctx, h.name, p)
		if err != nil {
			return err
		}
		if err := s.start(ctx, id); err != nil {
			return err
		}
		if err := s.succeed(ctx, id); err != nil {
			return err
		}
		if err := s.save(ctx, h.name, withoutFixable(h.fs, 1, s.r)); err != nil {
			return err
		}
		s.clk.add(30 * time.Minute)
		if err := s.st.SyncProposals(ctx, h.name, s.clk.t.UTC().Format(time.RFC3339Nano)); err != nil {
			return err
		}
		s.counts["verified_fixed"]++
		s.clk.add(6 * time.Hour)
		return s.next(ctx, h, 0.3)
	case x < 0.64: // the task failed
		id, err := s.approve(ctx, h.name, p)
		if err != nil {
			return err
		}
		if err := s.start(ctx, id); err != nil {
			return err
		}
		s.clk.add(3 * time.Minute)
		if err := s.st.FinishApproval(ctx, "system", id, "error", 1000+int(id), "task failed: apt lock held on the host"); err != nil {
			return err
		}
		s.counts["failed"]++
		return s.st.SyncProposals(ctx, h.name, "")
	case x < 0.72: // refused (rate limit): the proposal is open again, with the events
		id, err := s.approve(ctx, h.name, p)
		if err != nil {
			return err
		}
		s.counts["refused"]++
		return s.st.FinishApproval(ctx, seedActor, id, "refused", 0, "rate limit")
	case x < 0.80: // the findings went away before approval
		if err := s.save(ctx, h.name, withoutFixable(h.fs, 1, s.r)); err != nil {
			return err
		}
		if err := s.st.SyncProposals(ctx, h.name, ""); err != nil {
			return err
		}
		s.counts["superseded"]++
		s.clk.add(2 * time.Hour)
		return s.next(ctx, h, 0.2)
	default: // the target set changes while open
		s.counts["updated"]++
		return s.next(ctx, h, 0.25)
	}
}

// next saves a scan with a part drop of the fixable findings and syncs (a new proposal or a target update).
func (s *seeder) next(ctx context.Context, h hostPlanFindings, drop float64) error {
	if err := s.save(ctx, h.name, withoutFixable(h.fs, drop, s.r)); err != nil {
		return err
	}
	return s.st.SyncProposals(ctx, h.name, "")
}

// lastRound restores the full scan and leaves the proposal in one of the states a live system shows.
func (s *seeder) lastRound(ctx context.Context, h hostPlanFindings) error {
	if err := s.save(ctx, h.name, h.fs); err != nil {
		return err
	}
	if err := s.st.SyncProposals(ctx, h.name, ""); err != nil {
		return err
	}
	p, ok, err := s.openOf(ctx, h.name)
	if err != nil || !ok {
		return err
	}
	x := s.r.Float64()
	switch {
	case x < 0.55: // stays open
		s.counts["open"]++
		return nil
	case x < 0.63: // approved, the task is not started
		_, err := s.approve(ctx, h.name, p)
		s.counts["approved"]++
		return err
	case x < 0.71: // task running
		id, err := s.approve(ctx, h.name, p)
		if err != nil {
			return err
		}
		s.counts["started"]++
		return s.start(ctx, id)
	case x < 0.85: // task done, waiting for a package list (some of these turn stale below)
		id, err := s.approve(ctx, h.name, p)
		if err != nil {
			return err
		}
		if err := s.start(ctx, id); err != nil {
			return err
		}
		s.counts["awaiting_rescan"]++
		if fresh := time.Now().Add(-2 * time.Hour); s.r.Float64() < 0.5 && s.clk.t.Before(fresh) {
			s.clk.t = fresh // a task that ended recently stays "awaiting"; the older ones turn stale
		}
		return s.succeed(ctx, id)
	case x < 0.92: // the same CVEs survived the fix
		id, err := s.approve(ctx, h.name, p)
		if err != nil {
			return err
		}
		if err := s.start(ctx, id); err != nil {
			return err
		}
		if err := s.succeed(ctx, id); err != nil {
			return err
		}
		s.clk.add(time.Hour)
		s.counts["still_vulnerable"]++
		return s.st.SyncProposals(ctx, h.name, s.clk.t.UTC().Format(time.RFC3339Nano))
	default: // failed, a new open proposal follows
		id, err := s.approve(ctx, h.name, p)
		if err != nil {
			return err
		}
		if err := s.start(ctx, id); err != nil {
			return err
		}
		if err := s.st.FinishApproval(ctx, "system", id, "stopped", 1000+int(id), "stopped by an admin in Semaphore"); err != nil {
			return err
		}
		s.counts["failed"]++
		return s.st.SyncProposals(ctx, h.name, "")
	}
}

// finishRollouts lets some awaiting proposals go stale: the clock is far past their task.
func (s *seeder) finishRollouts(ctx context.Context, _ []hostPlanFindings) error {
	s.clk.t = time.Now().Add(-1 * time.Hour)
	return s.st.FlagStaleProposals(ctx, 6*time.Hour)
}

// assessAndFeedback adds a few assessments to every host and a feedback on some of its proposals.
func (s *seeder) assessAndFeedback(ctx context.Context, hosts []hostPlanFindings) error {
	s.clk.t = time.Now().Add(-30 * time.Minute)
	states := []string{store.AssessAffected, store.AssessNotAffected, store.AssessInvestigating}
	n := 0
	for _, h := range hosts {
		var fx []store.Finding
		for _, f := range h.fs {
			if fixable(f) {
				fx = append(fx, f)
			}
		}
		for i := 0; i < 3+s.r.Intn(6) && len(fx) > 0; i++ {
			f := fx[s.r.Intn(len(fx))]
			in := store.AssessInput{Host: h.name, VulnID: f.VulnID, State: states[s.r.Intn(len(states))], Note: "checked by the scale generator"}
			if in.State == store.AssessNotAffected {
				in.Justification = store.Justifications[s.r.Intn(len(store.Justifications))]
			}
			if _, err := s.st.AssessScoped(ctx, store.AllScope, seedActor, in); err != nil {
				continue // a pair that cannot be assessed (for example no such finding) is skipped
			}
			n++
		}
	}
	s.counts["assessments"] = n
	ps, err := s.st.ListProposals(ctx, 1000000)
	if err != nil {
		return err
	}
	fb := 0
	for _, p := range ps {
		if s.r.Float64() > 0.12 {
			continue
		}
		verdict, reason := store.VerdictOK, ""
		if s.r.Float64() < 0.4 {
			verdict, reason = store.VerdictWrongRank, "this host is behind a proxy, not exposed"
		}
		if _, err := s.st.AddFeedbackScoped(ctx, store.AllScope, "mcp-agent@example.org", p.ID, verdict, reason); err == nil {
			fb++
		}
	}
	s.counts["feedback"] = fb
	return nil
}
