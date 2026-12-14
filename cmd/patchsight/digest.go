package main

import (
	"context"
	"log/slog"
	"time"

	"patchsight/internal/config"
	"patchsight/internal/digest"
	"patchsight/internal/notify"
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

func (d digestStore) SetDigestChannelWeek(ctx context.Context, channel string, week int64, actNow int) error {
	return d.w.SetDigestChannelWeek(ctx, channel, week, actNow)
}

func (d digestStore) SetDigestTry(ctx context.Context, channel string, t store.DigestTry) error {
	return d.w.SetDigestTry(ctx, channel, t)
}

func (d digestStore) SetDigestLost(ctx context.Context, channel string, week int64) error {
	return d.w.SetDigestLost(ctx, channel, week)
}

// startDigest starts the weekly digest ([notify.digest], off by default). It sends by mail through
// [notify.email] and, with matrix = true, to the room of [notify.matrix].
func startDigest(ctx context.Context, cfg *config.Config, w, r *store.Store, log *slog.Logger) error {
	em, err := cfg.DigestEmail()
	if err != nil {
		return err
	}
	mx, err := cfg.DigestMatrix()
	if err != nil {
		return err
	}
	if em == nil && mx == nil {
		return nil
	}
	d := cfg.Notify.Digest
	j := &digest.Job{Src: digestStore{Store: r, w: w}, PublicURL: cfg.PublicURL,
		Weekday: d.DigestWeekday(), Hour: d.DigestHour(), Top: d.TopOrDefault(), Log: log, Now: time.Now}
	if em != nil { // not a nil pointer inside the interface
		j.Send = em
	}
	if mx != nil {
		j.Chat = notify.Fanout{Targets: []notify.Notifier{mx},
			Link: notify.LinkPolicy{PublicURL: cfg.PublicURL, AllowHTTP: cfg.Notify.AllowHTTP}}
	}
	if cfg.SLA.Enabled {
		days := cfg.SLA.Days()
		j.SLA = &days
	}
	goJob(ctx, "digest", func(ctx context.Context) { j.Run(ctx, digestInterval) })
	log.Info("weekly digest on", "weekday", d.DigestWeekday().String(), "hour_utc", d.DigestHour(), "email", em != nil, "matrix", mx != nil)
	return nil
}
