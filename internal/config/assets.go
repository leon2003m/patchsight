package config

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

// Asset kinds. An asset is third-party software on something PatchSight cannot
// inventory (appliance, NAS, vendor VM, SaaS).
const (
	AssetManual = "manual"
	AssetZabbix = "zabbix"
	AssetSaaS   = "saas"
)

// DefaultReviewDays is the review interval of an asset without review_days.
const DefaultReviewDays = 90

const maxReviewDays = 3650

var (
	assetIDRe  = regexp.MustCompile(`^[a-z0-9-]{1,48}$`)
	csafNameRe = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
	// csafProductRe: a CSAF product id (free text in the standard; kept to a safe set).
	csafProductRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,100}$`)
)

// Asset is one [[asset]] block of the assets file.
type Asset struct {
	ID     string `toml:"id"`
	Name   string `toml:"name"`
	Tenant string `toml:"tenant"`
	Kind   string `toml:"kind"`
	CPE    string `toml:"cpe"`
	// HardwareCPE (optional, part h) is the hardware model of a firmware or
	// software asset. With it, an NVD configuration that names other hardware
	// models only does not count for this asset.
	HardwareCPE string   `toml:"hardware_cpe"`
	Version     string   `toml:"version"` // manual only; "" = unknown
	Owner       string   `toml:"owner"`
	ReviewDays  int      `toml:"review_days"`
	CSAF        []string `toml:"csaf"`
	// CSAFProducts are CSAF product ids that mean this asset (besides the
	// match by CPE in the product tree).
	CSAFProducts []string   `toml:"csaf_products"`
	Zabbix       *AssetItem `toml:"zabbix"`
	// Address (optional) is where the crypto inventory probes this asset: host[:port][/proto]
	// (docs/CRYPTO-EXPOSURE.md). Empty = not probed.
	Address string `toml:"address"`

	// KEVVendor and KEVProduct override the names matched in the CISA KEV
	// catalogue (it has no CPE field). Empty = use the CPE vendor and product.
	KEVVendor  string `toml:"kev_vendor"`
	KEVProduct string `toml:"kev_product"`

	// Set by validation from the cpe.
	CPEPart    string `toml:"-"`
	CPEVendor  string `toml:"-"`
	CPEProduct string `toml:"-"`
	HWVendor   string `toml:"-"`
	HWProduct  string `toml:"-"`
}

// AssetItem is the [asset.zabbix] block: where the version comes from.
type AssetItem struct {
	Host      string `toml:"host"`
	ItemKey   string `toml:"item_key"`
	VersionRe string `toml:"version_re"` // exactly one capture group
	// MaxAge: an item value older than this no longer counts; the version is
	// then unknown. Default 24h, 5m..720h.
	MaxAge Duration `toml:"max_age"`
}

// Bounds of [asset.zabbix] max_age.
const (
	DefaultItemMaxAge = 24 * time.Hour
	minItemMaxAge     = 5 * time.Minute
	maxItemMaxAge     = 720 * time.Hour
)

type assetsFile struct {
	Assets []Asset `toml:"asset"`
}

// LoadAssets reads and validates the assets file. tenants are the ids an asset
// may name (the effective tenants of the main config); tenantsConfigured says
// whether [[tenant]] blocks exist (then the tenant field is required). Any
// problem is an error: a bad file stops startup.
func LoadAssets(path string, tenants []string, tenantsConfigured bool) ([]Asset, error) {
	var f assetsFile
	md, err := toml.DecodeFile(path, &f)
	if err != nil {
		return nil, fmt.Errorf("assets file: %w", err)
	}
	if u := md.Undecoded(); len(u) > 0 {
		return nil, fmt.Errorf("assets file: unknown keys: %v", u)
	}
	seen := map[string]bool{}
	for i := range f.Assets {
		a := &f.Assets[i]
		where := fmt.Sprintf("assets file: asset #%d", i+1)
		if a.ID != "" {
			where = fmt.Sprintf("assets file: asset %q", a.ID)
		}
		if err := a.validate(tenants, tenantsConfigured); err != nil {
			return nil, fmt.Errorf("%s: %w", where, err)
		}
		if seen[a.ID] {
			return nil, fmt.Errorf("%s: id is used twice", where)
		}
		seen[a.ID] = true
	}
	return f.Assets, nil
}

func (a *Asset) validate(tenants []string, tenantsConfigured bool) error {
	if !assetIDRe.MatchString(a.ID) {
		return errors.New("id must match [a-z0-9-]{1,48}")
	}
	if strings.TrimSpace(a.Name) == "" || strings.ContainsAny(a.Name+a.Owner+a.Version, "\x00\r\n") {
		return errors.New("name is required; name, owner and version must be single-line text")
	}
	if a.Address != "" {
		if _, err := ParseCryptoAddress(a.Address); err != nil {
			return fmt.Errorf("address: %w", err)
		}
	}
	if a.Tenant == "" {
		if tenantsConfigured {
			return errors.New("tenant is required when [[tenant]] blocks exist")
		}
		a.Tenant = DefaultTenantID
	}
	if !slices.Contains(tenants, a.Tenant) {
		return fmt.Errorf("tenant %q is unknown", a.Tenant)
	}
	if len(a.KEVVendor) > 100 || len(a.KEVProduct) > 100 || strings.ContainsAny(a.KEVVendor+a.KEVProduct, "\x00\r\n") {
		return errors.New("kev_vendor and kev_product must be single-line text of at most 100 bytes")
	}
	vendor, product, err := parseCPE(a.CPE)
	if err != nil {
		return err
	}
	a.CPEPart = strings.Split(a.CPE, ":")[2]
	a.CPEVendor, a.CPEProduct = vendor, product
	if a.HardwareCPE != "" {
		if a.CPEPart == "h" {
			return errors.New("hardware_cpe is only allowed when cpe is a firmware or software CPE (part o or a)")
		}
		if a.HWVendor, a.HWProduct, err = parseCPE(a.HardwareCPE); err != nil {
			return fmt.Errorf("hardware_cpe: %w", err)
		}
		if strings.Split(a.HardwareCPE, ":")[2] != "h" {
			return errors.New("hardware_cpe must be a hardware CPE (cpe:2.3:h:vendor:model:...)")
		}
	}
	if a.ReviewDays == 0 {
		a.ReviewDays = DefaultReviewDays
	}
	if a.ReviewDays < 1 || a.ReviewDays > maxReviewDays {
		return fmt.Errorf("review_days must be between 1 and %d", maxReviewDays)
	}
	for _, n := range a.CSAF {
		if !csafNameRe.MatchString(n) {
			return fmt.Errorf("csaf name %q must match [a-z0-9-]{1,32}", n)
		}
	}
	if len(a.CSAFProducts) > 50 {
		return errors.New("csaf_products has more than 50 entries")
	}
	for _, id := range a.CSAFProducts {
		if !csafProductRe.MatchString(id) {
			return fmt.Errorf("csaf_products entry %q must be 1..100 characters of letters, digits and ._:-", id)
		}
	}
	switch a.Kind {
	case AssetManual, AssetSaaS, AssetZabbix:
	default:
		return errors.New("kind must be manual, zabbix or saas")
	}
	if a.Kind != AssetManual && a.Version != "" {
		return errors.New("version is only allowed for kind manual")
	}
	if a.Kind != AssetZabbix {
		if a.Zabbix != nil {
			return errors.New("[asset.zabbix] is only allowed for kind zabbix")
		}
		return nil
	}
	z := a.Zabbix
	if z == nil || strings.TrimSpace(z.Host) == "" || strings.TrimSpace(z.ItemKey) == "" || z.VersionRe == "" {
		return errors.New("kind zabbix needs [asset.zabbix] with host, item_key and version_re")
	}
	re, err := regexp.Compile(z.VersionRe)
	if err != nil {
		return fmt.Errorf("version_re does not compile: %w", err)
	}
	if re.NumSubexp() != 1 {
		return errors.New("version_re must have exactly one capture group")
	}
	if z.MaxAge.Duration == 0 {
		z.MaxAge.Duration = DefaultItemMaxAge
	}
	if d := z.MaxAge.Duration; d < minItemMaxAge || d > maxItemMaxAge {
		return errors.New("[asset.zabbix] max_age must be between 5m and 720h")
	}
	return nil
}

// parseCPE checks a CPE 2.3 formatted string and returns vendor and product.
// Both must be set (not "*" or "-"); the version part is ignored.
func parseCPE(s string) (vendor, product string, err error) {
	parts := strings.Split(s, ":")
	if len(parts) != 13 || parts[0] != "cpe" || parts[1] != "2.3" || !slices.Contains([]string{"a", "o", "h"}, parts[2]) {
		return "", "", errors.New("cpe must be a CPE 2.3 string (cpe:2.3:<a|o|h>:vendor:product:...)")
	}
	// NVD CPE names are lower case; a lookup with other case would miss.
	vendor, product = strings.ToLower(parts[3]), strings.ToLower(parts[4])
	for _, p := range []string{vendor, product} {
		if p == "" || p == "*" || p == "-" {
			return "", "", errors.New("cpe needs a vendor and a product (not * or -)")
		}
	}
	return vendor, product, nil
}
