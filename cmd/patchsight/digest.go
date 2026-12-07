package main

import (
	"context"
	"log/slog"
	"time"

	"patchsight/internal/config"
	"patchsight/internal/digest"
	"patchsight/internal/store"
)

// digestInterval is how often the digest job looks at the clock.
const digestInterval = 10 * time.Minute

// digestStore reads on the read pool and keeps the state on the write side.
type digestStore struct {
	*store.Store // reads: the read pool
	w            *store.Store
}

func (d digestStore) SetDigestState(ctx context.Context, week int64, actNow int) error {
	return d.w.SetDigestState(ctx, week, actNow)
}

// startDigest starts the weekly digest mail ([notify.digest], off by default). It sends through
// [notify.email].
func startDigest(ctx context.Context, cfg *config.Config, w, r *store.Store, log *slog.Logger) error {
	em, err := cfg.DigestEmail()
	if err != nil || em == nil {
		return err
	}
	d := cfg.Notify.Digest
	j := &digest.Job{Src: digestStore{Store: r, w: w}, Send: em, PublicURL: cfg.PublicURL,
		Weekday: d.DigestWeekday(), Hour: d.DigestHour(), Top: d.TopOrDefault(), Log: log, Now: time.Now}
	if cfg.SLA.Enabled {
		days := cfg.SLA.Days()
		j.SLA = &days
	}
	go j.Run(ctx, digestInterval)
	log.Info("weekly digest on", "weekday", d.DigestWeekday().String(), "hour_utc", d.DigestHour())
	return nil
}
