package assetfeed

// Matching of third-party repository packages to NVD by CPE (docs/THIRD-PARTY-MATCH.md). The mapping of package
// names to CPE products is data of internal/knownrepo. The NVD data is fetched and the versions are compared by the
// same code as for external assets.

import (
	"context"
	"regexp"
	"slices"
	"strings"

	"patchsight/internal/advisory"
	"patchsight/internal/store"
)

var (
	// preSuffix: the Debian way to write a pre-release ("7.4.0~rc1", "18~beta1").
	preSuffix = regexp.MustCompile(`(?i)^(.*?)~(alpha|beta|rc)[.-]?([0-9]*)$`)
	// packSuffix: suffixes that say how the source was packed, not which release it is.
	packSuffix = regexp.MustCompile(`\+(dfsg|ds|repack|debian|ubuntu|security[-_])[0-9.]*$`)
)

// securityBuild is in the version of a rebuild with security fixes (Grafana "11.3.0+security-01"). NVD cannot tell it
// from the release it was built from: that release gives the findings, all under_investigation, and the package is
// never covered.
const securityBuild = "+security"

const securityPartial = "a +security build cannot be compared with NVD versions"

// UpstreamVersion reads the upstream release from a deb or rpm package version ("5:28.1.1-1~debian.12~bookworm" is
// "28.1.1", "17.6-1.pgdg13+1" is "17.6"). ok is false when the result is not a version that can be compared with
// NVD ranges: never a guess.
func UpstreamVersion(v string) (string, bool) {
	if i := strings.IndexByte(v, ':'); i >= 0 {
		if i == 0 || strings.Trim(v[:i], "0123456789") != "" {
			return "", false
		}
		v = v[i+1:]
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		// Debian revision or rpm release. A "+security-NN" is not one: it belongs to the upstream version.
		if !strings.HasSuffix(v[:i], "+security") {
			v = v[:i]
		}
	}
	for {
		t := packSuffix.ReplaceAllString(v, "")
		if t == v {
			break
		}
		v = t
	}
	if m := preSuffix.FindStringSubmatch(v); m != nil {
		v = m[1] + "-" + strings.ToLower(m[2]) + m[3]
	}
	// an unknown suffix ("~git", "+x") must not reach the comparison: there it would be ignored
	if v == "" || v[0] < '0' || v[0] > '9' || strings.ContainsAny(v, "+~") {
		return "", false
	}
	if _, err := advisory.ParseInstalledVersion(v); err != nil {
		return "", false
	}
	return v, true
}

// syncThirdParty stores which installed third-party packages are mapped to NVD products. With no known-repository
// list (the switch is off) it removes the rows.
func (r *Runner) syncThirdParty(ctx context.Context) error {
	if r.ThirdParty == nil {
		return r.Store.SaveThirdPartyMatches(ctx, false, nil)
	}
	pkgs, err := r.Store.ThirdPartyPackages(ctx)
	if err != nil {
		return err
	}
	var ms []store.ThirdPartyMatch
	for _, p := range pkgs {
		src := r.ThirdParty.MatchPackage(p.Name, p.Origin, p.Label, p.Repo)
		if src == nil {
			continue
		}
		cm := src.Mapping(p.Name)
		if cm == nil {
			continue
		}
		m := store.ThirdPartyMatch{InventoryKey: p.InventoryKey, Host: p.Host, Name: p.Name, Version: p.Version, SourceName: p.SourceName,
			SourceVersion: p.SourceVersion, Repo: src.Name, Partial: cm.Partial}
		for _, pr := range cm.Products {
			m.CPEs = append(m.CPEs, "a:"+pr)
		}
		m.Upstream, _ = UpstreamVersion(p.Version)
		if strings.Contains(p.Version, securityBuild) {
			m.Partial = securityPartial
		}
		ms = append(ms, m)
	}
	return r.Store.SaveThirdPartyMatches(ctx, true, ms)
}

// thirdPartyFindings decides the findings of the stored rows from the cached NVD data. A product without data gives
// nothing here: the package is then not covered (the store decides that from the feed state).
func (r *Runner) thirdPartyFindings(ctx context.Context, ms []store.ThirdPartyMatch, kev map[string]bool, nvd map[string][]store.NVDRow) ([]store.Finding, error) {
	type key struct{ cpes, upstream string }
	decided := map[key][]store.Finding{}
	var out []store.Finding
	for _, m := range ms {
		if m.Upstream == "" {
			continue
		}
		rebuild := strings.Contains(m.Version, securityBuild)
		k := key{strings.Join(m.CPEs, " "), m.Upstream}
		fs, ok := decided[k]
		if !ok {
			best := map[string]int{}
			ranges := map[string][]Range{} // every range of a CVE, over all mapped products
			for _, cpe := range m.CPEs {
				rows, have := nvd[cpe]
				if !have {
					var err error
					if rows, err = r.Store.ListNVD(ctx, cpe); err != nil {
						return nil, err
					}
					nvd[cpe] = rows
				}
				for _, n := range rows {
					ranges[n.CVE] = append(ranges[n.CVE], storedRanges(n.Configs)...)
					f, listed := matchCVE(m.Upstream, n, kev[n.CVE])
					if !listed {
						continue
					}
					f.Title = strings.TrimPrefix(cpe, "a:") + " " + m.Upstream
					i, seen := best[f.VulnID]
					switch {
					case !seen:
						best[f.VulnID] = len(fs)
						fs = append(fs, f)
					case fs[i].Status != "affected" && f.Status == "affected" || fs[i].FixedVersion == "" && f.FixedVersion != "":
						fs[i] = f
					}
				}
			}
			for i := range fs {
				fs[i].FixedVersion = clearOfRanges(fs[i].FixedVersion, ranges[fs[i].VulnID])
			}
			decided[k] = fs
		}
		for _, f := range fs {
			f.Host, f.Pkg, f.Installed = m.Host, m.Name, m.Version
			f.SourceName, f.SourceVersion = m.SourceName, m.SourceVersion
			f.Title = "NVD by CPE (known source " + m.Repo + "): " + f.Title
			if rebuild { // f is a copy: the decided findings stay as they are for other hosts
				f.Status = "under_investigation"
			}
			out = append(out, f)
		}
	}
	return out, nil
}

// storedRanges reads the ranges of one NVD entry. Unreadable data is one range that cannot be compared.
func storedRanges(configs string) []Range {
	rs, err := ParseRanges(configs)
	if err != nil {
		return []Range{{Bad: true}}
	}
	return rs
}

// clearOfRanges returns the first version from fix on that is in none of the ranges: a fixed version must not be
// affected itself. "" when there is no such known version (a range without an excluded end holds it, or a range
// cannot be compared).
func clearOfRanges(fix string, rs []Range) string {
	for fix != "" {
		v, err := advisory.ParseVersion(fix)
		if err != nil {
			return ""
		}
		next := fix
		for _, rg := range rs {
			in, err := rg.contains(v)
			if err != nil {
				return ""
			}
			if in {
				next = rg.EndExcl // above v, as v is in the range; "" = no known end
				break
			}
		}
		if next == fix {
			return fix
		}
		fix = next
	}
	return ""
}

// matchCVE is Decide for one NVD entry and an upstream version. The status is "affected" or, when the ranges cannot
// be compared, "under_investigation". The fixed version is the highest excluded end of the ranges that hold the version.
func matchCVE(version string, n store.NVDRow, kev bool) (store.Finding, bool) {
	rs := storedRanges(n.Configs)
	// no range: the product is only the platform of this CVE, not the vulnerable part
	if len(rs) == 0 {
		return store.Finding{}, false
	}
	res, listed := Decide(version, Candidate{VulnID: n.CVE, Source: "nvd", KEV: kev, CVSS: n.CVSS, Ranges: rs})
	if !listed {
		return store.Finding{}, false
	}
	f := store.Finding{VulnID: n.CVE, Severity: res.Severity, Status: "under_investigation",
		URL: "https://nvd.nist.gov/vuln/detail/" + n.CVE}
	if f.Severity == "NONE" {
		f.Severity = "LOW"
	}
	if res.State != store.AssetAffected {
		return f, true
	}
	f.Status = "affected"
	v, err := advisory.ParseInstalledVersion(version)
	if err != nil {
		return f, true
	}
	var fixed []advisory.Version
	var texts []string
	for _, rg := range rs {
		if in, err := rg.contains(v); err != nil || !in || rg.EndExcl == "" {
			continue
		}
		if e, err := advisory.ParseVersion(rg.EndExcl); err == nil {
			fixed, texts = append(fixed, e), append(texts, rg.EndExcl)
		}
	}
	if len(fixed) > 0 {
		best := 0
		for i := range fixed {
			if fixed[i].Compare(fixed[best]) > 0 {
				best = i
			}
		}
		f.FixedVersion = texts[best]
	}
	return f, true
}

// recomputeThirdParty writes the findings of the third-party matches.
func (r *Runner) recomputeThirdParty(ctx context.Context, kevRows []store.KEVRow, nvd map[string][]store.NVDRow) error {
	ms, err := r.Store.ThirdPartyMatches(ctx)
	if err != nil {
		return err
	}
	kev := make(map[string]bool, len(kevRows))
	for _, k := range kevRows {
		kev[k.CVE] = true
	}
	fs, err := r.thirdPartyFindings(ctx, ms, kev, nvd)
	if err != nil {
		return err
	}
	return r.Store.SaveThirdPartyFindings(ctx, fs)
}

// thirdPartyKeys adds the CPE keys of the third-party matches to the keys the round fetches, with the tenants of
// their hosts.
func (r *Runner) thirdPartyKeys(ctx context.Context, byKey map[string]store.AssetRow, tenants map[string]map[string]bool) error {
	ms, err := r.Store.ThirdPartyMatches(ctx)
	if err != nil || len(ms) == 0 {
		return err
	}
	pkgs, err := r.Store.ThirdPartyPackages(ctx)
	if err != nil {
		return err
	}
	tenantOf := map[string]string{}
	for _, p := range pkgs {
		tenantOf[p.Host] = p.Tenant
	}
	for _, m := range ms {
		for _, cpe := range m.CPEs {
			parts := strings.SplitN(cpe, ":", 3)
			if len(parts) != 3 || slices.Contains(parts, "") {
				continue
			}
			if _, ok := byKey[cpe]; !ok {
				byKey[cpe] = store.AssetRow{CPEPart: parts[0], CPEVendor: parts[1], CPEProduct: parts[2]}
			}
			if tenants[cpe] == nil {
				tenants[cpe] = map[string]bool{}
			}
			tenants[cpe][tenantOf[m.Host]] = true
		}
	}
	return nil
}
