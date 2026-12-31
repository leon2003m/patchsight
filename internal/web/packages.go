package web

import (
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"patchsight/internal/store"
)

// packagesSpec is the sort whitelist of /packages. Default: the worst open
// severity first, then the most open CVEs.
var packagesSpec = listSpec{
	Path: "/packages", DefSort: "worst", DefDesc: false, DefPer: store.MaxPackagePage,
	Cols: []listCol{
		{Key: "name", Label: "Package"},
		{Key: "kind", Label: "Kind"},
		{Key: "versions", Label: "Versions", Num: true, DescFirst: true},
		{Key: "hosts", Label: "Hosts", Num: true, DescFirst: true},
		{Key: "cves", Label: "Open CVEs", Num: true, DescFirst: true},
		{Key: "worst", Label: "Worst severity"},
	},
}

// packagesFilters are the filter params every /packages link keeps.
func packagesFilters(q, kind string) url.Values {
	v := url.Values{}
	if q != "" {
		v.Set("q", q)
	}
	if kind != "" {
		v.Set("kind", kind)
	}
	return v
}

// handlePackages is the fleet-wide package inventory: dpkg and language
// packages of the hosts in the user's scope, searchable by name, with every
// version in use and the hosts running it. Hosts without a current package
// list are counted on the page: a missing package never reads as "not
// installed anywhere".
func (s *Server) handlePackages(w http.ResponseWriter, r *http.Request, sess Session) {
	q := r.URL.Query()
	query := strings.TrimSpace(q.Get("q"))
	if rs := []rune(query); len(rs) > store.MaxPackageQueryRunes {
		query = string(rs[:store.MaxPackageQueryRunes])
	}
	kind := store.CanonicalPackageKind(q.Get("kind"))
	lp := parseList(q, packagesSpec)

	readInv := func() (store.PackageInventory, error) {
		return s.store.PackageInventoryScoped(r.Context(), s.scopeOf(sess.Identity).Store(), store.PackageFilter{
			Query: query, Kind: kind, Sort: lp.Sort, Desc: lp.Desc, Limit: lp.Per, Offset: lp.Offset(),
		})
	}
	inv, err := readInv()
	inv, err = lastPage(&lp, inv, err, len(inv.Rows), inv.Total, readInv)
	if err != nil {
		s.log.Error("package inventory", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	d := s.base(sess, "Packages")
	if query != "" && len(inv.Groups) > 0 {
		// one lookup for the whole page: open vulnerabilities per package name
		names := make([]string, len(inv.Rows))
		for i, row := range inv.Rows {
			names[i] = row.Name
		}
		if m, ferr := s.store.OpenGroupsByPackageScoped(r.Context(), s.scopeOf(sess.Identity).Store(), query, names); ferr != nil {
			s.log.Error("package vulnerability hints", "err", ferr) // the page stays usable without the hints
		} else {
			d.PkgOpenVulns = m
		}
	}
	d.Pkgs = inv
	d.PkgQuery = query
	if inv.KindKnown(kind) {
		d.PkgKind = kind
	}
	if len(inv.Rows) > 0 && lp.Sort != "versions" && !slices.ContainsFunc(inv.Rows, func(r store.PackageRow) bool { return r.Versions != 1 }) {
		// every package of the page has one version: the column says nothing
		d.PkgHideVersions = true
		lp.spec.Cols = slices.DeleteFunc(slices.Clone(lp.spec.Cols), func(c listCol) bool { return c.Key == "versions" })
	}
	d.List = lp.view(packagesFilters(query, d.PkgKind), inv.Total)
	d.PkgAllURL = lp.kindURL(packagesFilters(query, ""))
	for _, k := range inv.Kinds {
		d.PkgKindLinks = append(d.PkgKindLinks, kindLink{Kind: k, URL: lp.kindURL(packagesFilters(query, k)), On: k == d.PkgKind})
	}
	s.render(w, http.StatusOK, "packages", d)
}

// kindLink is one segment of the kind filter of the packages page.
type kindLink struct {
	Kind string
	URL  template.URL
	On   bool
}
