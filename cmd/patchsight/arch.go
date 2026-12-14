package main

import (
	"context"
	"log/slog"

	"patchsight/internal/archsec"
	"patchsight/internal/config"
	"patchsight/internal/store"
)

// staleAfterRefreshes: the tracker data counts as stale after this many refresh intervals.
const staleAfterRefreshes = 3

// startArch starts the Arch Linux Security Tracker download (when [arch] url is set) and the
// scan of the Arch Linux hosts. The scan runs even with the feed off: without data an Arch host
// is then recorded as not covered, never as clean. With no Arch host it does nothing.
func startArch(ctx context.Context, cfg *config.Config, st *store.Store, log *slog.Logger) {
	a := cfg.Arch
	goJob(ctx, "arch-feed", (&archsec.Refresher{Store: st, URL: a.URL, Refresh: a.Refresh.Duration, AllowHTTP: a.AllowHTTP, Log: log}).Run)
	goJob(ctx, "arch-scanner", (&archsec.Scanner{Store: st, StaleAfter: staleAfterRefreshes * a.Refresh.Duration, Log: log}).Run)
	if a.URL != "" {
		log.Info("Arch Linux Security Tracker feed on", "refresh", a.Refresh.Duration)
	}
}
