package main

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"patchsight/internal/config"
	"patchsight/internal/llm"
	"patchsight/internal/store"
)

// Bounds of the precondition extraction (docs/ASSESSMENT.md, part 2). The worker
// is background work, never part of a request.
const (
	extractInterval    = time.Minute      // between passes
	extractFirstDelay  = 30 * time.Second // lets the first scan land
	extractPerPass     = 5                // CVEs asked per pass: bounded LLM load
	extractMaxFailures = 2                // consecutive failures that end a pass
	// extractOfflineInterval is the wait after a pass that found the AI offline. It keeps the probes
	// well below [llm] max_requests_per_hour.
	extractOfflineInterval = 5 * time.Minute
)

// extractionStore is the part of the store the worker needs.
type extractionStore interface {
	ExtractionCandidates(ctx context.Context, limit int) ([]store.ExtractionJob, error)
	SaveExtraction(ctx context.Context, vuln, hash string, ps []store.Precondition) error
	SaveExtractionFailure(ctx context.Context, vuln, hash, msg string) error
	SaveLLMOffline(ctx context.Context) error
}

var _ extractionStore = (*store.Store)(nil)

// extractionReader reads the candidate list through the read pool (a
// minute-by-minute query that must not queue on the writer connection); the
// results are saved through the writer.
type extractionReader struct {
	*store.Store
	r *store.Store
}

func (e extractionReader) ExtractionCandidates(ctx context.Context, limit int) ([]store.ExtractionJob, error) {
	return e.r.ExtractionCandidates(ctx, limit)
}

// preconditionExtractor is *llm.Extractor.
type preconditionExtractor interface {
	Extract(ctx context.Context, vulnID, title, description string) ([]llm.Precondition, error)
}

// extractionPass asks the model for the preconditions of the next CVEs (highest
// severity, newest first; only current findings with a description and no
// valid cached result), at most perPass of them, each bounded by timeout. The
// result or the failure is cached in SQLite. It returns how many were cached
// and how many failed. An offline AI backend (llm.ErrOffline) ends the pass:
// the CVE stays pending, only the time of the offline result is stored. The log
// never carries CVE text.
func extractionPass(ctx context.Context, st extractionStore, ex preconditionExtractor, perPass int, timeout time.Duration, log *slog.Logger) (cached, failed int, offline bool) {
	jobs, err := st.ExtractionCandidates(ctx, perPass)
	if err != nil {
		log.Error("precondition extraction: list candidates", "err", err)
		return 0, 0, false
	}
	streak := 0
	for _, j := range jobs {
		if ctx.Err() != nil {
			return cached, failed, false
		}
		cctx, cancel := context.WithTimeout(ctx, timeout)
		ps, err := ex.Extract(cctx, j.VulnID, j.Title, j.Description)
		cancel()
		if err == nil {
			err = st.SaveExtraction(ctx, j.VulnID, j.Hash, toStorePreconditions(ps))
		}
		if errors.Is(err, llm.ErrDeferred) {
			return cached, failed, false // budget or quiet hours: end the pass, no failure is saved
		}
		if errors.Is(err, llm.ErrOffline) && ctx.Err() == nil {
			if serr := st.SaveLLMOffline(ctx); serr != nil {
				log.Error("precondition extraction: store offline state", "err", serr)
			}
			log.Info("AI offline, extraction paused", "err", err)
			return cached, failed, true
		}
		if err != nil {
			if ctx.Err() != nil {
				return cached, failed, false // shutting down: not a failure of the CVE
			}
			failed++
			streak++
			// The error text is ours (never CVE text or the model's answer).
			if serr := st.SaveExtractionFailure(ctx, j.VulnID, j.Hash, err.Error()); serr != nil {
				log.Error("precondition extraction: store failure", "err", serr)
			}
			log.Warn("precondition extraction failed", "cve", j.VulnID, "err", err)
			if streak >= extractMaxFailures {
				return cached, failed, false
			}
			continue
		}
		streak = 0
		cached++
	}
	return cached, failed, false
}

func toStorePreconditions(ps []llm.Precondition) []store.Precondition {
	out := make([]store.Precondition, len(ps))
	for i, p := range ps {
		out[i] = store.Precondition{Fact: p.Fact, Question: p.Question, Safe: p.Safe}
	}
	return out
}

// newExtractor returns nil (not an error) when [llm] is disabled.
func newExtractor(c config.LLM) (*llm.Extractor, error) {
	cl, err := newLLMClient(c)
	if err != nil || cl == nil {
		return nil, err
	}
	return llm.NewExtractor(cl), nil
}

// startExtraction starts the background worker of the local AI's precondition
// extraction. With [llm] disabled nothing is started: no goroutine, no network
// calls, and part 1 works exactly as before. It reports whether it started.
func startExtraction(ctx context.Context, cfg *config.Config, st, readPool *store.Store, log *slog.Logger) (bool, error) {
	ex, err := newExtractor(cfg.LLM)
	if err != nil || ex == nil {
		return false, err
	}
	timeout := cfg.LLM.Timeout.Duration
	goJob(ctx, "precondition-extraction", func(ctx context.Context) {
		t := time.NewTimer(extractFirstDelay)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			c, f, offline := extractionPass(ctx, extractionReader{Store: st, r: readPool}, ex, extractPerPass, timeout, log)
			if c+f > 0 {
				log.Info("precondition extraction pass", "cached", c, "failed", f)
			}
			wait := extractInterval
			if offline {
				wait = extractOfflineInterval
			}
			t.Reset(wait)
		}
	})
	log.Info("AI precondition extraction on", "per_pass", extractPerPass, "interval", extractInterval)
	return true, nil
}
