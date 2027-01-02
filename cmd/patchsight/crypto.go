package main

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"patchsight/internal/config"
	"patchsight/internal/cryptopolicy"
	"patchsight/internal/cryptoscan"
	"patchsight/internal/store"
)

// setCryptoPolicy sets the cryptography policy on the stores. It must run before the collector starts, so
// that the first cryptography scans of the hosts are rated with the configured rules.
func setCryptoPolicy(cfg *config.Config, st, readPool *store.Store) (*cryptopolicy.Policy, error) {
	if !cfg.Crypto.Enabled {
		return nil, nil //nolint:nilnil // nil means crypto scanning is disabled by configuration.
	}
	pol, err := cfg.Crypto.Policy()
	if err != nil {
		return nil, err
	}
	st.SetCryptoPolicy(pol)
	readPool.SetCryptoPolicy(pol)
	return pol, nil
}

// startCrypto re-rates the stored crypto observations at once when [cryptography] is on (a changed rule
// shows without a rescan) and starts the network probe (docs/CRYPTO-EXPOSURE.md) only when
// cryptography.network_probe is true. The host data itself comes from the Zabbix item patchsight.crypto.host,
// which the collector reads. Off: no goroutine, no network call, nothing in the status API.
func startCrypto(ctx context.Context, cfg *config.Config, st, readPool *store.Store, log *slog.Logger) error {
	pol, err := setCryptoPolicy(cfg, st, readPool)
	if err != nil || pol == nil {
		return err
	}
	goJob(ctx, "crypto-reevaluate", func(ctx context.Context) {
		if changed, err := st.ReevaluateCrypto(ctx); err != nil {
			log.Error("crypto policy re-evaluation", "err", err)
		} else if changed {
			log.Info("crypto policy changed: stored observations re-rated", "rules", len(pol.Rules()))
		}
	})
	if cfg.Crypto.ProbeWarn() {
		log.Warn(config.ProbeOnWarning)
	}
	if !cfg.Crypto.ProbeOn() {
		// Results of an earlier probe run are not checked again: they must not stay current.
		assets := map[string]bool{}
		for _, a := range cfg.Assets {
			if a.Address != "" {
				assets[a.ID] = true
			}
		}
		if err := st.ExpireCryptoNetworkData(ctx, assets, time.Now()); err != nil {
			return fmt.Errorf("crypto inventory: expire network probe data: %w", err)
		}
		log.Info("crypto inventory on: data comes from the Zabbix item patchsight.crypto.host; the network probe is off (crypto.network_probe)")
		return nil
	}
	sc := cryptoscan.New(cryptoscan.Options{
		Cfg: cfg.Crypto, Assets: cfg.Assets, Store: st, Log: log,
		Hosts: func(ctx context.Context) ([]cryptoscan.HostAddr, error) {
			hs, err := st.ListHostNamesScoped(ctx, store.AllScope)
			if err != nil {
				return nil, err
			}
			out := make([]cryptoscan.HostAddr, len(hs))
			for i, h := range hs {
				out[i] = cryptoscan.HostAddr{Name: h.Name, IPs: h.IPs}
			}
			return out, nil
		},
	})
	goJob(ctx, "crypto-scanner", sc.Run)
	return nil
}

// cryptoCounts is the status API source of the crypto object (nil when [cryptography] is off).
func cryptoCounts(cfg *config.Config, readPool *store.Store) func(context.Context, store.Scope) (store.CryptoFleet, store.CryptoRunInfo, error) {
	if !cfg.Crypto.Enabled {
		return nil
	}
	return func(ctx context.Context, sc store.Scope) (store.CryptoFleet, store.CryptoRunInfo, error) {
		f, err := readPool.CryptoFleetCounts(ctx, sc)
		if err != nil {
			return f, store.CryptoRunInfo{}, err
		}
		run, err := readPool.CryptoLastRun(ctx)
		return f, run, err
	}
}
