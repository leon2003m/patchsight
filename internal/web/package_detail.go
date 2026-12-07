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
	HistURL    string
}

// handlePackageDetail lists every host in the user's scope that has one package,
// with the installed version and when the package last changed on the host
// (from the package change log of the patch history). Sorted and paged in SQL.
func (s *Server) handlePackageDetail(w http.ResponseWriter, r *http.Request, sess Session) {
	q := r.URL.Query()
	name, kind := strings.TrimSpace(q.Get("name")), q.Get("kind")
	if kind == "" {
		kind = store.PackageKindDpkg
	}
	if !pkgNameRE.MatchString(name) || !pkgKindRE.MatchString(kind) {
		s.fail(w, sess, http.StatusBadRequest, "That is not a valid package.")
		return
	}
	lp := parseList(q, pkgHostsSpec)
	pg, err := s.store.PackageHostsScoped(r.Context(), s.scopeOf(sess.Identity).Store(), kind, name, lp.Sort, lp.Desc, lp.Per, lp.Offset())
	if err != nil {
		s.log.Error("package hosts", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	p := &pkgDetailPage{Kind: kind, Name: name, Page: pg,
		VulnsURL: "/vulns?q=" + url.QueryEscape(name), HistURL: "/history/package?name=" + url.QueryEscape(name)}
	for _, row := range pg.Rows {
		hr := pkgHostRow{Host: row.Host, Version: row.Version, HostURL: hostPath(row.Host)}
		if row.UpdatedAt > 0 {
			hr.Updated, hr.UpdatedTitle = histTime(row.UpdatedAt)[:10], histTime(row.UpdatedAt)
		}
		p.Rows = append(p.Rows, hr)
	}
	p.List = lp.view(url.Values{"kind": {kind}, "name": {name}}, pg.Total)
	d := s.base(sess, name)
	d.PkgDetail = p
	s.render(w, http.StatusOK, "package", d)
}
