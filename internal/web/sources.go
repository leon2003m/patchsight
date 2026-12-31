package web

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"patchsight/internal/store"
)

// Package sources: the origins of the packages that no configured distro archive carries (see
// store/sources.go for what the collector does and does not report).

// sourceOriginRE is the shape of a source name: an origin or label (inventory reOrigin) or a repository (reRepo).
var sourceOriginRE = regexp.MustCompile(`^[A-Za-z0-9._+/:~ -]{1,200}$`)

var sourcesSpec = listSpec{
	Path: "/sources", DefSort: "name", DefPer: store.MaxContainerImagesPage,
	Cols: []listCol{
		{Key: "name", Label: "Source"},
		{Key: "hosts", Label: "Hosts", Num: true, DescFirst: true},
		{Key: "packages", Label: "Packages", Num: true, DescFirst: true},
	},
}

// handleSources lists the package sources seen on the hosts in scope.
func (s *Server) handleSources(w http.ResponseWriter, r *http.Request, sess Session) {
	q := r.URL.Query()
	query := strings.TrimSpace(q.Get("q"))
	if rs := []rune(query); len(rs) > store.MaxSourceQueryRunes {
		query = string(rs[:store.MaxSourceQueryRunes])
	}
	lp := parseList(q, sourcesSpec)
	res, err := s.store.SourcesScoped(r.Context(), s.scopeOf(sess.Identity).Store(), lp.filter(query))
	if err != nil {
		s.log.Error("sources", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	d := s.base(sess, "Package sources")
	d.Sources = res
	d.KnownSources = s.knownSources(res.Rows)
	d.PkgQuery = query
	f := url.Values{}
	if query != "" {
		f.Set("q", query)
	}
	d.List = lp.view(f, res.Total)
	s.render(w, http.StatusOK, "sources", d)
}

func sourceSpec(origin, tab string) listSpec {
	cols := []listCol{{Key: "name", Label: "Host"}, {Key: "count", Label: "Packages", Num: true, DescFirst: true}}
	if tab == "packages" {
		cols = []listCol{{Key: "name", Label: "Package"}, {Key: "count", Label: "Hosts", Num: true, DescFirst: true}, {Key: "versions", Label: "Versions", Num: true, DescFirst: true}}
	}
	return listSpec{Path: "/sources/" + url.PathEscape(origin), DefSort: "name", DefPer: store.MaxContainerImagesPage, Cols: cols}
}

// handleSource is the detail page of one source: its hosts or its packages (tab), sorted and paged on the server.
func (s *Server) handleSource(w http.ResponseWriter, r *http.Request, sess Session) {
	origin := r.PathValue("origin")
	if !sourceOriginRE.MatchString(origin) {
		s.fail(w, sess, http.StatusNotFound, "Package source not found.")
		return
	}
	q := r.URL.Query()
	tab := "hosts"
	if q.Get("tab") == "packages" {
		tab = "packages"
	}
	lp := parseList(q, sourceSpec(origin, tab))
	readDet := func() (store.SourceDetail, error) {
		return s.store.SourceDetailScoped(r.Context(), s.scopeOf(sess.Identity).Store(), origin, tab, lp.Sort, lp.Desc, lp.Offset(), lp.Per)
	}
	det, err := readDet()
	det, err = lastPage(&lp, det, err, len(det.HostRows)+len(det.PackageRows), det.Total, readDet)
	if err != nil {
		s.log.Error("source detail", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	if !det.Found {
		s.fail(w, sess, http.StatusNotFound, "Package source not found.")
		return
	}
	d := s.base(sess, "Package source "+origin)
	d.Source = det
	d.KnownSource = tagOf(s.knownRepos.Match(det.AnyOrigin, det.Label, det.Repo))
	d.SourceTab = tab
	d.List = lp.view(url.Values{"tab": {tab}}, det.Total)
	s.render(w, http.StatusOK, "source", d)
}
