package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"patchsight/internal/assetfeed"
	"patchsight/internal/config"
	"patchsight/internal/store"
)

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestCSAFNames(t *testing.T) {
	if csafNames(&config.Config{}) != nil {
		t.Error("no providers: nil")
	}
	cfg := &config.Config{CSAFProviders: []config.CSAFProvider{{Name: "cisco"}, {Name: "siemens"}}}
	if got := csafNames(cfg); !slices.Equal(got, []string{"cisco", "siemens"}) {
		t.Errorf("%v", got)
	}
}

func TestTenantIDs(t *testing.T) {
	if got := tenantIDs(&config.Config{}); !slices.Equal(got, []string{config.DefaultTenantID}) {
		t.Errorf("no [[tenant]] block gives the implicit tenant: %v", got)
	}
	cfg := &config.Config{Tenants: []config.Tenant{{ID: "b"}, {ID: "a"}}}
	if got := tenantIDs(cfg); !slices.Equal(got, []string{"b", "a"}) {
		t.Errorf("configured order is kept: %v", got)
	}
}

func TestAssetHosts(t *testing.T) {
	cfg := &config.Config{Assets: []config.Asset{
		{ID: "z1", Zabbix: &config.AssetItem{Host: "sw1"}},
		{ID: "z2", Zabbix: &config.AssetItem{Host: ""}}, // no host: not mapped
		{ID: "m"}, // no zabbix block
		{ID: "z3", Zabbix: &config.AssetItem{Host: "fw1"}},
	}}
	got := assetHosts(cfg)
	if len(got) != 2 || got["sw1"] != "z1" || got["fw1"] != "z3" {
		t.Errorf("%v", got)
	}
	if got := assetHosts(&config.Config{}); got == nil || len(got) != 0 {
		t.Errorf("empty config gives an empty, non-nil map: %v", got)
	}
}

// countSrc is a CountSource that records that it was asked.
type countSrc struct {
	assetfeed.CountSource
	asked bool
}

func (c *countSrc) ListAssetsScoped(context.Context, store.Scope) ([]store.AssetRow, error) {
	c.asked = true
	return nil, errors.New("stop here")
}

func TestAssetCounts(t *testing.T) {
	src := &countSrc{}
	if assetCounts(&config.Config{}, src) != nil {
		t.Error("without an assets file the status response has no assets object")
	}
	f := assetCounts(&config.Config{AssetsFile: "/etc/assets.toml"}, src)
	if f == nil {
		t.Fatal("assets file set: want a source")
	}
	if _, err := f(context.Background(), store.AllScope, time.Now()); err == nil || !src.asked {
		t.Errorf("the source must be asked and its error returned: %v asked=%v", err, src.asked)
	}
}

func TestVersionReader(t *testing.T) {
	log := quietLog()
	zab := func(id, host, re string) config.Asset {
		return config.Asset{ID: id, Kind: config.AssetZabbix, Zabbix: &config.AssetItem{Host: host, ItemKey: "k", VersionRe: re}}
	}
	// no zabbix asset: no reader
	vr, err := versionReader(&config.Config{Assets: []config.Asset{{ID: "m", Kind: config.AssetManual}, {ID: "z", Kind: config.AssetZabbix}}}, nil, log)
	if vr != nil || err != nil {
		t.Errorf("no zabbix asset with an item: %v %v", vr, err)
	}
	// bad regexp
	if _, err := versionReader(&config.Config{Assets: []config.Asset{zab("a", "h", "(")}}, nil, log); err == nil {
		t.Error("bad regexp must be an error")
	}
	// zabbix.url empty: the reader runs without a source
	cfg := &config.Config{Assets: []config.Asset{zab("a", "h1", `^(\d+)$`), zab("b", "h2", `v(\S+)`)}}
	vr, err = versionReader(cfg, nil, log)
	if err != nil || vr == nil || vr.Src != nil || len(vr.Specs) != 2 || vr.Specs[0].AssetID != "a" || vr.Specs[1].Host != "h2" {
		t.Fatalf("%+v %v", vr, err)
	}
	// zabbix.url set: the token file must be readable and not empty
	cfg.Zabbix.URL = "https://zabbix.example/api_jsonrpc.php"
	cfg.Zabbix.TokenFile = filepath.Join(t.TempDir(), "missing")
	if _, err := versionReader(cfg, nil, log); err == nil {
		t.Error("missing token file must be an error")
	}
	tok := filepath.Join(t.TempDir(), "tok")
	if err := os.WriteFile(tok, []byte("abc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Zabbix.TokenFile = tok
	vr, err = versionReader(cfg, nil, log)
	if err != nil || vr == nil || vr.Src == nil {
		t.Fatalf("%+v %v", vr, err)
	}
}

func TestAppVersionPrefersLinkTimeValue(t *testing.T) {
	old := buildVersion
	defer func() { buildVersion = old }()
	buildVersion = "v1.2.3-link"
	if got := appVersion(); got != "v1.2.3-link" {
		t.Errorf("%q", got)
	}
	buildVersion = ""
	if got := appVersion(); got == "" || strings.ContainsAny(got, " \n") {
		t.Errorf("fallback version must be one non-empty word: %q", got)
	}
}

func TestCryptoCountsOff(t *testing.T) {
	if cryptoCounts(&config.Config{}, nil) != nil {
		t.Error("[cryptography] off: no source")
	}
	if cryptoCounts(&config.Config{Crypto: config.Crypto{Enabled: true}}, nil) == nil {
		t.Error("[cryptography] on: want a source")
	}
}
