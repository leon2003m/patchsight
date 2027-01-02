package web

import (
	"net/http"
	"net/url"
	"strings"

	"patchsight/internal/inventory"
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
	Confirmed       []store.UnmanagedConfirmed
	Path, KindLabel string
	// ClassLabel is the class of a classified file ("" for unknown software).
	ClassLabel string
	NHosts     int
	Hosts      []unmanagedHost
	// More is the number of hosts after the first ones; Rest are those that open in place, Unlisted the
	// number beyond them, which MoreURL (the row with every host) lists.
	More, Unlisted int
	Rest           []unmanagedHost
	MoreURL        string
}

// unmanagedHost is one host of a row: its page, and URL, the item on its Software tab.
type unmanagedHost struct{ Name, HostURL, URL string }

// unmanagedView is the data of the page.
// unmanagedInlineHosts is how many host names a row shows before "+N"; the expanded row shows all.
const unmanagedInlineHosts = 3

// unmanagedFoldHosts bounds the host names that open in place behind "+N more".
const unmanagedFoldHosts = 100

type unmanagedView struct {
	Page                     store.UnmanagedPage
	Rows, Classified         []unmanagedRow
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
	readPg := func() (store.UnmanagedPage, error) {
		return s.store.UnmanagedFleetScoped(r.Context(), s.scopeOf(sess.Identity).Store(), kind, text, lp.Sort, lp.Desc, lp.Per, lp.Offset(), store.UnmanagedHostsAll)
	}
	pg, err := readPg()
	pg, err = lastPage(&lp, pg, err, len(pg.Items), pg.Total, readPg)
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
		v.Rows = append(v.Rows, unmanagedRowOf(it, expand, store.OriginUnmanaged))
	}
	for _, it := range pg.Classified {
		v.Classified = append(v.Classified, unmanagedRowOf(it, expand, store.OriginClassified))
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

// classLabels are the texts of the classes of a file (see lab/agent/pw-classify.sh).
var classLabels = map[string]string{
	inventory.PathOwnScript:    "Own script",
	inventory.PathComposeStack: "Compose project",
	inventory.PathDataDir:      "Data folder",
}

// unmanagedRowOf builds the row of one item. origin is the origin filter that the host links open.
func unmanagedRowOf(it store.UnmanagedItem, expand bool, origin string) unmanagedRow {
	row := unmanagedRow{Confirmed: it.Confirmed, Path: it.Path, NHosts: it.NHosts, KindLabel: "File", ClassLabel: classLabels[it.Class]}
	if it.Kind == store.UnmanagedProcess {
		row.KindLabel = "Program"
	}
	hosts := it.Hosts
	link := func(h string) unmanagedHost {
		return unmanagedHost{Name: h, HostURL: hostPath(h), URL: hostPath(h) + "/software?" + url.Values{"origin": {origin}, "q": {it.Path}}.Encode()}
	}
	var rest []string
	if !expand && len(hosts) > unmanagedInlineHosts {
		hosts, rest = hosts[:unmanagedInlineHosts], hosts[unmanagedInlineHosts:min(len(hosts), unmanagedFoldHosts)]
	}
	for _, h := range hosts {
		row.Hosts = append(row.Hosts, link(h))
	}
	for _, h := range rest {
		row.Rest = append(row.Rest, link(h))
	}
	row.Unlisted = it.NHosts - len(hosts) - len(rest)
	if row.More = it.NHosts - len(hosts); row.More > 0 {
		row.MoreURL = "/unmanaged?" + url.Values{"kind": {it.Kind}, "q": {it.Path}, "expand": {"1"}}.Encode()
	}
	return row
}
