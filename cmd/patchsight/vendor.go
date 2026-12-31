package main

import (
	"context"
	"log/slog"

	"patchsight/internal/config"
	"patchsight/internal/store"
	"patchsight/internal/vendor"
)

// startVendor starts the vendor verdict refresher. Both sources are off by
// default (empty URL): then no goroutine runs, no network call is made, and
// what an earlier run stored is removed.
func startVendor(ctx context.Context, cfg *config.Config, st *store.Store, log *slog.Logger) {
	v := cfg.Vendor
	if v.DebianURL == "" && v.RedHatURL == "" && v.UbuntuURL == "" {
		// The delete can be slow after an upgrade: it runs after listen opened (no refresher runs here).
		goJob(ctx, "clear-vendor-verdicts", func(ctx context.Context) {
			for _, s := range []string{store.VendorDebian, store.VendorRedHat, store.VendorUbuntu} {
				if err := st.ClearVendorSource(ctx, s); err != nil {
					log.Error("clear vendor verdicts", "source", s, "err", err)
				}
			}
		})
		return
	}
	r := &vendor.Refresher{Store: st, DebianURL: v.DebianURL, DebianReleases: v.DebianReleases, RedHatURL: v.RedHatURL,
		PerMinute: v.RedHatPerMinute, UbuntuURL: v.UbuntuURL, UbuntuPerMinute: v.UbuntuPerMinute, Refresh: v.Refresh.Duration, AllowHTTP: v.AllowHTTP, Log: log}
	goJob(ctx, "vendor-feeds", r.Run)
	log.Info("vendor verdict sources on", "debian", v.DebianURL != "", "redhat", v.RedHatURL != "", "ubuntu", v.UbuntuURL != "", "refresh", v.Refresh.Duration)
}
