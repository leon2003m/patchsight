package main

import (
	"context"
	"log/slog"
	"regexp"
	"time"

	"patchsight/internal/assetfeed"
	"patchsight/internal/config"
	"patchsight/internal/secret"
	"patchsight/internal/store"
	"patchsight/internal/zabbix"
)

// startAssetFeeds starts the loop that fetches NVD data for the external
// assets and recomputes their findings. KEV comes from the exploit feed
// (exploit.kev_url). Disabled matches are cleared here, before any loop or download.
func startAssetFeeds(ctx context.Context, cfg *config.Config, st *store.Store, log *slog.Logger) error {
	// Confirmed unmanaged software is matched by the same loop, so it runs
	// whenever the NVD feed is on, also without an assets file.
	if !cfg.Inventory.ThirdPartyMatch {
		if err := st.SaveThirdPartyMatches(ctx, false, nil); err != nil {
			return err
		}
		if err := st.SaveThirdPartyFindings(ctx, nil); err != nil {
			return err
		}
		if len(cfg.Assets) == 0 && cfg.NVD.URL == "" {
			return nil
		}
	}
	var key secret.Secret
	if cfg.NVD.APIKeyFile != "" {
		var err error
		if key, err = secret.FromFile(cfg.NVD.APIKeyFile); err != nil {
			return err
		}
	}
	r := &assetfeed.Runner{Store: st, NVDURL: cfg.NVD.URL, APIKey: key, Refresh: cfg.NVD.Refresh.Duration,
		AllowHTTP: cfg.NVD.AllowHTTP, Log: log,
		CSAFRefresh: cfg.CSAF.Refresh.Duration, CSAFAllowHTTP: cfg.CSAF.AllowHTTP, FirmwareMatch: cfg.Firmware.MatchCVEs}
	for _, p := range cfg.CSAFProviders {
		r.CSAF = append(r.CSAF, assetfeed.CSAFProvider{Name: p.Name, URL: p.URL, MirrorURL: p.MirrorURL, WindowDays: p.MaxAgeDays})
	}
	if cfg.Inventory.ThirdPartyMatch {
		set, err := cfg.KnownRepos.Set()
		if err != nil {
			return err
		}
		r.ThirdParty = set
		if cfg.NVD.URL == "" {
			log.Warn("inventory.third_party_match is on, but nvd.url is empty: third-party packages stay not covered")
		}
	}
	vr, err := versionReader(cfg, st, log)
	if err != nil {
		return err
	}
	if vr != nil {
		r.Versions, r.VersionEvery = vr, cfg.Zabbix.PollInterval.Duration
	}
	startFeedRunner(ctx, r)
	log.Info("external asset feeds on", "assets", len(cfg.Assets), "nvd", cfg.NVD.URL != "", "kev", cfg.Exploit.KEVURL != "", "csaf_providers", len(cfg.CSAFProviders))
	return nil
}

// startFeedRunner starts the feed loop; a test replaces it to see the state the start leaves before the loop does anything.
var startFeedRunner = func(ctx context.Context, r *assetfeed.Runner) { goJob(ctx, "asset-feeds", r.Run) }

// csafNames lists the configured CSAF providers.
func csafNames(cfg *config.Config) []string {
	if len(cfg.CSAFProviders) == 0 {
		return nil // nil, not an empty list: the status answer leaves the field out
	}
	l := make([]string, 0, len(cfg.CSAFProviders))
	for _, p := range cfg.CSAFProviders {
		l = append(l, p.Name)
	}
	return l
}

// assetCounts is the status API source of the external asset counters, nil
// without an assets file (the status response then has no assets object).
func assetCounts(cfg *config.Config, src assetfeed.CountSource) func(context.Context, store.Scope, time.Time) (assetfeed.Counts, error) {
	if cfg.AssetsFile == "" {
		return nil
	}
	csaf := map[string]bool{}
	for _, n := range csafNames(cfg) {
		csaf[n] = true
	}
	nvdOn := cfg.NVD.URL != ""
	return func(ctx context.Context, sc store.Scope, now time.Time) (assetfeed.Counts, error) {
		return assetfeed.CountsFor(ctx, src, sc, nvdOn, csaf, now)
	}
}

// versionReader builds the reader of the Zabbix-item versions, or nil when no
// asset has kind zabbix. Without zabbix.url the reader still runs and records
// "Zabbix is not configured" as the reason the version is unknown.
func versionReader(cfg *config.Config, st *store.Store, log *slog.Logger) (*assetfeed.VersionReader, error) {
	var specs []assetfeed.ItemSpec
	for _, a := range cfg.Assets {
		if a.Kind != config.AssetZabbix || a.Zabbix == nil {
			continue
		}
		re, err := regexp.Compile(a.Zabbix.VersionRe) // validated at load
		if err != nil {
			return nil, err
		}
		specs = append(specs, assetfeed.ItemSpec{AssetID: a.ID, Host: a.Zabbix.Host, Key: a.Zabbix.ItemKey, Re: re})
	}
	if len(specs) == 0 {
		return nil, nil //nolint:nilnil // nil means asset scanning is disabled by configuration.
	}
	vr := &assetfeed.VersionReader{Specs: specs, Store: st, Log: log}
	if cfg.Zabbix.URL != "" {
		tok, err := secret.FromFile(cfg.Zabbix.TokenFile)
		if err != nil {
			return nil, err
		}
		vr.Src = zabbix.New(cfg.Zabbix.URL, tok, cfg.Zabbix.Timeout.Duration, nil)
	} else {
		log.Warn("asset versions: zabbix.url is empty, Zabbix assets stay at version unknown")
	}
	return vr, nil
}

// assetRows converts the validated assets file into store rows.
func assetRows(cfg *config.Config) []store.AssetRow {
	rows := make([]store.AssetRow, 0, len(cfg.Assets))
	for _, a := range cfg.Assets {
		src := "none"
		switch {
		case a.Kind == config.AssetZabbix:
			src = "zabbix"
		case a.Kind == config.AssetManual && a.Version != "":
			src = "config"
		}
		var maxAge time.Duration
		if a.Zabbix != nil {
			maxAge = a.Zabbix.MaxAge.Duration
		}
		rows = append(rows, store.AssetRow{VersionMaxAge: maxAge,
			ID: a.ID, TenantID: a.Tenant, Kind: a.Kind, Name: a.Name,
			CPEVendor: a.CPEVendor, CPEProduct: a.CPEProduct,
			Version: a.Version, VersionSource: src, Owner: a.Owner, ReviewDays: a.ReviewDays,
			CPEPart: a.CPEPart, KEVVendor: a.KEVVendor, KEVProduct: a.KEVProduct,
			CSAF: a.CSAF, CSAFProducts: a.CSAFProducts, HWVendor: a.HWVendor, HWProduct: a.HWProduct,
		})
	}
	return rows
}
