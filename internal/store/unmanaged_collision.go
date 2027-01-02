package store

import (
	"context"
	"database/sql"
	"strings"
)

// Name collisions of a confirmation. The findings of a confirmation come from
// its CPE vendor:product only (the asset matcher), never from a package of the
// same name: a deb, pypi or npm package is matched by ecosystem and source in
// the scan, and an asset by CPE. A name that two of them share is therefore no
// match, but it is a likely slip of the admin (the distribution package is the
// managed one, or the vendor is the wrong one), so the confirm form shows it as
// a hint. A hint never blocks the confirmation and never lowers a finding.

// ConfirmationCollisionsScoped returns hint texts for a confirmation that is
// about to be saved: packages of the host with the same name as the product or
// the CPE product, and NVD products of the same name under another vendor. The
// host must be in sc (ErrHostNotVisible otherwise). An empty result means no
// collision was found.
func (s *Store) ConfirmationCollisionsScoped(ctx context.Context, sc Scope, host string, in UnmanagedConfirmationInput) ([]string, error) {
	tenant, ok, err := s.HostTenantScoped(ctx, sc, host)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrHostNotVisible
	}
	// one host, or (AllHosts) every host of its tenant
	if in.AllHosts {
		return s.collisions(ctx, `host IN (SELECT name FROM hosts WHERE tenant_id=?1)`, tenant, tenant, in)
	}
	return s.collisions(ctx, `host=?1`, host, tenant, in)
}

// ConfirmationCollisionsOfScoped is the same check for a saved confirmation c
// of a tenant in sc (none otherwise).
func (s *Store) ConfirmationCollisionsOfScoped(ctx context.Context, sc Scope, c UnmanagedConfirmation) ([]string, error) {
	if _, ok, err := s.GetUnmanagedConfirmationScoped(ctx, sc, c.ID); err != nil || !ok {
		return nil, err
	}
	in := UnmanagedConfirmationInput{Product: c.Product, CPEVendor: c.CPEVendor, CPEProduct: c.CPEProduct, AllHosts: c.Host == ""}
	if c.Host == "" {
		return s.collisions(ctx, `host IN (SELECT name FROM hosts WHERE tenant_id=?1)`, c.TenantID, c.TenantID, in)
	}
	return s.collisions(ctx, `host=?1`, c.Host, c.TenantID, in)
}

// collisions builds the hints. tenant is the tenant of the confirmation: the NVD
// hint names only feeds of that tenant's own assets, because a feed name carries
// a vendor:product that another tenant tracks (as AssetFeedStates does).
func (s *Store) collisions(ctx context.Context, hostSet string, arg any, tenant string, in UnmanagedConfirmationInput) ([]string, error) {
	names := collisionNames(in)
	if len(names) == 0 {
		return nil, nil
	}
	var hints []string
	for _, nn := range names {
		n, typed := nn[0], nn[1]
		// exact names (lower case and as typed) so the name index is used: a
		// tenant can hold millions of package rows. A name in another mixed
		// case gives no hint; the hint is advice, never coverage.
		pk, err := queryAll(ctx, s.db, `SELECT name FROM packages WHERE name IN (?2, ?3) AND `+hostSet+` LIMIT 1`,
			func(r *sql.Rows, p *string) error { return r.Scan(p) }, arg, n, typed)
		if err != nil {
			return nil, err
		}
		if len(pk) > 0 {
			hints = append(hints, "This "+scopeWord(in.AllHosts)+" has an operating-system package "+pk[0]+" with the same name. Check that the confirmed product is not that package: the package is covered by the distribution scan, this entry only by its CPE.")
		}
		lp, err := queryAll(ctx, s.db, `SELECT DISTINCT ecosystem, name FROM lang_packages WHERE name IN (?2, ?3) AND `+hostSet+` ORDER BY ecosystem`,
			func(r *sql.Rows, p *[2]string) error { return r.Scan(&p[0], &p[1]) }, arg, n, typed)
		if err != nil {
			return nil, err
		}
		for _, p := range lp {
			hints = append(hints, "This "+scopeWord(in.AllHosts)+" has a "+p[0]+" package "+p[1]+" with the same name. It is a different item with its own findings; this entry is matched by CPE only.")
		}
	}
	if in.CPEProduct != "" {
		own := FeedPrefixNVD + "a:" + in.CPEVendor + ":" + in.CPEProduct
		fs, err := queryAll(ctx, s.db, `SELECT f.name FROM feed_state f WHERE f.name LIKE ?1 ESCAPE '\' AND f.name<>?2
  AND EXISTS (SELECT 1 FROM assets a WHERE a.tenant_id=?3 AND a.cpe_product=?4
    AND ?5||(CASE WHEN a.cpe_part='' THEN 'a' ELSE a.cpe_part END)||':'||a.cpe_vendor||':'||a.cpe_product=f.name)
ORDER BY f.name LIMIT 5`,
			func(r *sql.Rows, p *string) error { return r.Scan(p) }, FeedPrefixNVD+`a:%:`+likeEscape(in.CPEProduct), own, tenant, in.CPEProduct, FeedPrefixNVD)
		if err != nil {
			return nil, err
		}
		for _, f := range fs {
			if v := strings.TrimPrefix(f, FeedPrefixNVD+"a:"); strings.HasSuffix(v, ":"+in.CPEProduct) {
				hints = append(hints, "The NVD also lists a product "+in.CPEProduct+" under the vendor "+strings.TrimSuffix(v, ":"+in.CPEProduct)+". Check that the CPE vendor "+in.CPEVendor+" is the right one: another vendor gives other CVEs.")
			}
		}
	}
	return hints, nil
}

// collisionNames are the names to compare with package names: the product
// and the CPE product, each as {lower case, as typed}.
func collisionNames(in UnmanagedConfirmationInput) [][2]string {
	var out [][2]string
	for _, t := range []string{strings.TrimSpace(in.Product), strings.TrimSpace(in.CPEProduct)} {
		n := strings.ToLower(t)
		if n == "" {
			continue
		}
		dup := false
		for _, o := range out {
			dup = dup || o[0] == n
		}
		if !dup {
			out = append(out, [2]string{n, t})
		}
	}
	return out
}

func scopeWord(all bool) string {
	if all {
		return "tenant (on at least one host)"
	}
	return "host"
}
