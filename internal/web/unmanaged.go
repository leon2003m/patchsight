package web

import (
	"net/http"
	"net/url"
	"strings"

	"patchsight/internal/store"
)

// The "Unknown software" page (/unmanaged): every file and running program that the hosts report
// outside the package manager, with the number of hosts and the hosts. The rows are the ones the
// Software tab of a host shows behind its "Unmanaged" origin filter. They are NOT scanned for CVEs:
// the page says so, and "not covered" never means clean. The store keeps no times for them (a refresh
// rewrites the rows of a host), so there is no first or last seen.

var unmanagedSpec = listSpec{
	Path: "/unmanaged", DefSort: store.UnmanagedSortHosts, DefDesc: true, DefPer: 25,
	Cols: []listCol{
		{Key: store.UnmanagedSortPath, Label: "File or program"},
		{Key: store.UnmanagedSortKind, Label: "Kind"},
		{Key: store.UnmanagedSortHosts, Label: "Hosts", Num: true, DescFirst: true},
		{Label: "Where", NoSort: true},
	},
}

// unmanagedRow is one row of the page.
type unmanagedRow struct {
	Path, KindLabel string
	NHosts          int
	Hosts           []unmanagedHost
	// More is the number of hosts not listed; MoreURL opens the row with every host.
	More    int
	MoreURL string
}

type unmanagedHost struct{ Name, URL string }

// unmanagedView is the data of the page.
// unmanagedInlineHosts is how many host names a row shows before "+N"; the expanded row shows all.
const unmanagedInlineHosts = 3

type unmanagedView struct {
	Page                     store.UnmanagedPage
	Rows                     []unmanagedRow
	Kind, Query              string
	All, Files, Procs        string // the links of the kind switch
	Expanded                 bool
	List                     *ListView
	HostsKnown, HostsUnknown int
}

func (s *Server) handleUnmanaged(w http.ResponseWriter, r *http.Request, sess Session) {
	q := r.URL.Query()
	kind := ""
	switch q.Get("kind") {
	case store.UnmanagedFile, store.UnmanagedProcess:
		kind = q.Get("kind")
	}
	text := strings.TrimSpace(q.Get("q"))
	if rs := []rune(text); len(rs) > 100 {
		text = string(rs[:100])
	}
	expand := q.Get("expand") == "1"
	lp := parseList(q, unmanagedSpec)
	hostsMax := store.UnmanagedHostsListed
	if expand {
		hostsMax = store.UnmanagedHostsAll
	}
	pg, err := s.store.UnmanagedFleetScoped(r.Context(), s.scopeOf(sess.Identity).Store(), kind, text, lp.Sort, lp.Desc, lp.Per, lp.Offset(), hostsMax)
	if err != nil {
		s.log.Error("unmanaged software", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	filters := url.Values{"kind": {kind}, "q": {text}}
	if expand {
		filters.Set("expand", "1")
	}
	v := &unmanagedView{Page: pg, Kind: kind, Query: text, Expanded: expand, HostsKnown: pg.HostsKnown, HostsUnknown: pg.HostsUnknown}
	v.List = lp.view(filters, pg.Total)
	for _, it := range pg.Items {
		row := unmanagedRow{Path: it.Path, NHosts: it.NHosts, KindLabel: "File"}
		if it.Kind == store.UnmanagedProcess {
			row.KindLabel = "Program"
		}
		hosts := it.Hosts
		if !expand && len(hosts) > unmanagedInlineHosts {
			hosts = hosts[:unmanagedInlineHosts]
		}
		for _, h := range hosts {
			row.Hosts = append(row.Hosts, unmanagedHost{Name: h, URL: hostPath(h) + "/software?" + url.Values{"origin": {store.OriginUnmanaged}, "q": {it.Path}}.Encode()})
		}
		if row.More = it.NHosts - len(hosts); row.More > 0 {
			row.MoreURL = "/unmanaged?" + url.Values{"kind": {it.Kind}, "q": {it.Path}, "expand": {"1"}}.Encode()
		}
		v.Rows = append(v.Rows, row)
	}
	link := func(k string) string {
		f := url.Values{}
		if k != "" {
			f.Set("kind", k)
		}
		if text != "" {
			f.Set("q", text)
		}
		if len(f) == 0 {
			return "/unmanaged"
		}
		return "/unmanaged?" + f.Encode()
	}
	v.All, v.Files, v.Procs = link(""), link(store.UnmanagedFile), link(store.UnmanagedProcess)
	d := s.base(sess, "Unknown software")
	d.Unmanaged = v
	s.render(w, http.StatusOK, "unmanaged", d)
}
