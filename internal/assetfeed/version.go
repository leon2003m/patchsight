package assetfeed

import (
	"context"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"patchsight/internal/advisory"
	"patchsight/internal/exploit"
	"patchsight/internal/store"
	"patchsight/internal/zabbix"
)

// Bounds of the Zabbix version read.
const (
	maxValueBytes   = 64 << 10 // the regex never sees more than this
	cutOffBytes     = 65530    // Zabbix cuts a text item silently at 65535 bytes
	maxVersionBytes = 64
	maxFutureSkew   = time.Hour
	defaultMaxAge   = 24 * time.Hour
)

// ItemSource is the part of the Zabbix client the version reader needs.
type ItemSource = zabbix.ItemSource

// ItemSpec says where the version of one asset comes from.
type ItemSpec struct {
	AssetID string
	Host    string // Zabbix technical host name
	Key     string // item key
	Re      *regexp.Regexp
}

// VersionReader reads the version of Zabbix assets from their items. It only
// records what it finds (or why it found nothing); whether a stored value is
// still current is decided by EffectiveVersion when the findings are computed.
type VersionReader struct {
	Src   ItemSource // nil: Zabbix is not configured, every asset gets a problem
	Specs []ItemSpec
	Store *store.Store
	Log   *slog.Logger
}

// Poll reads every item once. A Zabbix API failure changes nothing: the stored
// value then ages out by itself and the asset falls back to "version unknown".
func (v *VersionReader) Poll(ctx context.Context) {
	if len(v.Specs) == 0 {
		return
	}
	var hosts map[string]zabbix.Host
	if v.Src != nil {
		hs, err := v.Src.Hosts(ctx)
		if err != nil {
			if ctx.Err() == nil {
				v.Log.Warn("asset versions: reading Zabbix hosts failed", "err", exploit.OneLine(err.Error()))
			}
			return
		}
		hosts = make(map[string]zabbix.Host, len(hs))
		for _, h := range hs {
			hosts[h.Name] = h
		}
	}
	for _, sp := range v.Specs {
		if ctx.Err() != nil {
			return
		}
		version, problem, clock, err := v.read(ctx, sp, hosts)
		if err != nil { // API failure on this item: leave it, it ages out
			if ctx.Err() == nil {
				v.Log.Warn("asset version: reading the Zabbix item failed", "asset", sp.AssetID, "err", exploit.OneLine(err.Error()))
			}
			continue
		}
		if serr := v.Store.SaveAssetVersion(ctx, sp.AssetID, version, problem, clock); serr != nil {
			v.Log.Error("save asset version", "asset", sp.AssetID, "err", serr)
		}
	}
}

// read returns the parsed version, or the problem that kept it from being
// found. err is set only for a failed API call (nothing is recorded then).
func (v *VersionReader) read(ctx context.Context, sp ItemSpec, hosts map[string]zabbix.Host) (version, problem string, clock time.Time, err error) {
	if v.Src == nil {
		return "", "Zabbix is not configured (zabbix.url is empty)", time.Time{}, nil
	}
	h, ok := hosts[sp.Host]
	if !ok {
		return "", "Zabbix host " + oneLineCap(sp.Host, 80) + " not found", time.Time{}, nil
	}
	items, err := v.Src.Items(ctx, []string{h.ID}, []string{sp.Key})
	if err != nil {
		return "", "", time.Time{}, err
	}
	var it *zabbix.Item
	for i := range items {
		if items[i].HostID == h.ID && items[i].Key == sp.Key {
			it = &items[i]
			break
		}
	}
	if it == nil {
		return "", "item " + oneLineCap(sp.Key, 80) + " not found on the host", time.Time{}, nil
	}
	if it.State == "1" {
		return "", "the item is not supported by Zabbix (the last item run failed)", time.Time{}, nil
	}
	val, clock, has, err := v.Src.LatestValue(ctx, *it)
	if err != nil {
		return "", "", time.Time{}, err
	}
	if !has {
		return "", "the item has no value yet", time.Time{}, nil
	}
	version, problem = ParseItemVersion(sp.Re, val)
	return version, problem, clock, nil
}

// ParseItemVersion applies the asset's version_re to an item value (untrusted
// text). An empty version comes with the problem; the problem text carries a
// short one-line excerpt of the value.
func ParseItemVersion(re *regexp.Regexp, value string) (version, problem string) {
	if len(value) >= cutOffBytes {
		return "", "the item value is cut off at Zabbix' size limit"
	}
	if len(value) > maxValueBytes {
		value = value[:maxValueBytes]
	}
	m := re.FindStringSubmatch(value)
	if m == nil {
		return "", "version_re does not match the item value " + `"` + oneLineCap(value, 80) + `"`
	}
	ver := strings.TrimSpace(m[1])
	if ver == "" || len(ver) > maxVersionBytes || !printable(ver) {
		return "", "version_re captured no usable version (" + `"` + oneLineCap(m[1], 40) + `")`
	}
	return ver, ""
}

func printable(s string) bool {
	for _, r := range s {
		if r < 0x21 || r == 0x7f || r == 0xfffd {
			return false
		}
	}
	return true
}

// oneLineCap makes untrusted text a single short line.
func oneLineCap(s string, n int) string {
	s = exploit.OneLine(s)
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "") + "..."
	}
	return s
}

// EffectiveVersion is the version the matcher may use for an asset, and, when
// that is empty for a Zabbix asset, the reason. A stale item, a missing value
// or a parse problem all give "unknown", never a quieter result.
func EffectiveVersion(a store.AssetRow, now time.Time) (version, note string) {
	if a.VersionSource != "zabbix" {
		return AssetVersion(a), unparsableNote(AssetVersion(a))
	}
	if a.VersionProblem != "" {
		return "", a.VersionProblem
	}
	t, err := time.Parse(time.RFC3339Nano, a.VersionClock)
	if err != nil || a.VersionSeen == "" {
		if a.VersionChecked == "" {
			return "", "the Zabbix item has not been read yet"
		}
		return "", "the Zabbix item gave no version"
	}
	maxAge := a.VersionMaxAge
	if maxAge <= 0 {
		maxAge = defaultMaxAge
	}
	age := now.Sub(t)
	if age > maxAge {
		return "", fmt.Sprintf("the Zabbix item value is %s old (limit %s): stale", roundAge(age), maxAge)
	}
	if age < -maxFutureSkew {
		return "", "the Zabbix item value is dated in the future"
	}
	return a.VersionSeen, unparsableNote(a.VersionSeen)
}

// unparsableNote says why a version that is set cannot be compared ("" = fine or not set).
// The matcher then lists every CVE as assess; the asset counts as version unknown.
func unparsableNote(version string) string {
	if version == "" {
		return ""
	}
	if _, err := advisory.ParseInstalledVersion(version); err != nil {
		return "the version cannot be compared with advisory ranges"
	}
	return ""
}

// VersionUsable says whether the matcher can compare the version. An empty or unparsable
// version is not usable.
func VersionUsable(version string) bool { return version != "" && unparsableNote(version) == "" }

// ItemAge describes how old the item value is ("" = no value).
func ItemAge(a store.AssetRow, now time.Time) string {
	t, err := time.Parse(time.RFC3339Nano, a.VersionClock)
	if err != nil {
		return ""
	}
	return roundAge(now.Sub(t))
}

func roundAge(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%dd", int(d/(24*time.Hour)))
	case d >= time.Hour:
		return fmt.Sprintf("%dh", int(d/time.Hour))
	}
	return fmt.Sprintf("%dm", int(d/time.Minute))
}
