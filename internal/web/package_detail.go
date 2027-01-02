package web

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"patchsight/internal/store"
)

// pkgKindRE is what the kind of a package may look like (dpkg or an ecosystem name).
var pkgKindRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)

// pkgHostsSpec is the sort whitelist of the host list of a package. Default: the
// most recently changed first.
var pkgHostsSpec = listSpec{
	Path: "/package", DefSort: store.PkgHostSortUpdated, DefDesc: true, DefPer: 25,
	Cols: []listCol{
		{Key: store.PkgHostSortHost, Label: "Host"},
		{Key: store.PkgHostSortVersion, Label: "Installed version"},
		{Key: store.PkgHostSortUpdated, Label: "Last updated", DescFirst: true},
	},
}

// pkgHostRow is one host row of the package page.
type pkgHostRow struct {
	Host, Version, Updated, UpdatedTitle string
	HostURL                              string
}

// pkgDetailPage is the data of /package?kind=&name=.
type pkgDetailPage struct {
	Kind, Name string
	Page       store.PackageHostsPage
	Rows       []pkgHostRow
	List       *ListView
	VulnsURL   string
	// HostsURL and HistURL are the package page and its CVE history page (a plain link, no tabs); Tab is "hosts" or "history".
	HostsURL, HistURL, Tab, Base string
}

// handlePackageDetail lists every host in the user's scope that has one package,
// with the installed version and when the package last changed on the host
// (from the package change log of the patch history). Sorted and paged in SQL.
func (s *Server) handlePackageDetail(w http.ResponseWriter, r *http.Request, sess Session) {
	s.pkgTab(w, r, sess, "hosts")
}

// handlePackageHistory is the CVE history of a package: its own page, linked from the package page.
func (s *Server) handlePackageHistory(w http.ResponseWriter, r *http.Request, sess Session) {
	s.pkgTab(w, r, sess, "history")
}

// pkgTab is the page of a package (the hosts that have it) or its CVE history page. There is no
// tab row: the package page links to the history. Each page loads only its own table.
func (s *Server) pkgTab(w http.ResponseWriter, r *http.Request, sess Session, tab string) {
	q := r.URL.Query()
	name, kind := strings.TrimSpace(q.Get("name")), store.CanonicalPackageKind(q.Get("kind"))
	histKind := kind // the history page without a kind shows every kind
	if kind == "" {
		kind = store.PackageKindOS
	}
	if !pkgNameRE.MatchString(name) || !pkgKindRE.MatchString(kind) {
		s.fail(w, sess, http.StatusBadRequest, "That is not a valid package.")
		return
	}
	p := &pkgDetailPage{Kind: kind, Name: name, Tab: tab,
		VulnsURL: "/vulns?q=" + url.QueryEscape(name), Base: "/package"}
	p.HostsURL = "/package?" + url.Values{"name": {name}, "kind": {kind}}.Encode()
	p.HistURL = "/package/history?" + url.Values{"name": {name}, "kind": {kind}}.Encode()
	d := s.base(sess, name)
	d.PkgDetail, d.Tab = p, tab
	d.Crumbs = []crumb{{"Packages", "/packages"}, {name, ""}}
	if tab == "history" {
		d.Crumbs = []crumb{{"Packages", "/packages"}, {name, p.HostsURL}, {"CVE history", ""}}
		d.TabTitle = "CVE history"
		if !s.pkgHistory(w, r, sess, name, histKind, &d) {
			return
		}
		s.render(w, http.StatusOK, "package", d)
		return
	}
	lp := parseList(q, pkgHostsSpec)
	readPg := func() (store.PackageHostsPage, error) {
		return s.store.PackageHostsScoped(r.Context(), s.scopeOf(sess.Identity).Store(), kind, name, lp.Sort, lp.Desc, lp.Per, lp.Offset())
	}
	pg, err := readPg()
	pg, err = lastPage(&lp, pg, err, len(pg.Rows), pg.Total, readPg)
	if err != nil {
		s.log.Error("package hosts", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	p.Page = pg
	for _, row := range pg.Rows {
		hr := pkgHostRow{Host: row.Host, Version: row.Version, HostURL: hostPath(row.Host)}
		if row.UpdatedAt > 0 {
			hr.Updated, hr.UpdatedTitle = histTime(row.UpdatedAt)[:10], histTime(row.UpdatedAt)
		}
		p.Rows = append(p.Rows, hr)
	}
	p.List = lp.view(url.Values{"kind": {kind}, "name": {name}}, pg.Total)
	s.render(w, http.StatusOK, "package", d)
}
