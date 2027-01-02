package web

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"patchsight/internal/store"
)

// moduleRow is one software module with its links.
type moduleRow struct {
	store.SoftwareModule
	HostURL   string // the host page
	ListURL   string // the module list on the software tab of the host
	DetailURL string
}

func moduleRows(ms []store.SoftwareModule) []moduleRow {
	out := make([]moduleRow, len(ms))
	for i, m := range ms {
		out[i] = moduleRow{SoftwareModule: m, HostURL: hostPath(m.Host), ListURL: hostPath(m.Host) + "/software#modules",
			DetailURL: "/module?" + url.Values{"host": {m.Host}, "path": {m.Path}, "source": {m.Source}}.Encode()}
	}
	return out
}

// modulesSpec is the sort whitelist of the module list. The default is worst first.
var modulesSpec = listSpec{
	Path: "/modules", DefSort: "worst", DefPer: 25,
	Cols: []listCol{
		{Key: "worst", Label: "Worst first", BarOnly: true},
		{Key: "product", Label: "Product"},
		{Key: "version", Label: "Version"},
		{Key: "host", Label: "Host"},
		{Key: "path", Label: "Path"},
		{Key: "source", Label: "Source"},
		{Key: "coverage", Label: "Coverage"},
		{Key: "open", Label: "Open CVEs", Num: true, DescFirst: true},
	},
}

// moduleWorstRank orders the default list: open CVEs on a module that is not covered, open CVEs on a covered
// one, not covered (unknown, not clean), covered without findings.
func moduleWorstRank(m store.SoftwareModule) int {
	rank := 0
	if m.Open == 0 {
		rank = 2
	}
	if m.Coverage == store.ModCovered {
		rank++
	}
	return rank
}

// sortModules sorts all modules (before the page is cut). Ties keep the order of the store (host, product, path).
func sortModules(ms []store.SoftwareModule, key string, desc bool) {
	// unknown sorts above a covered 0 and below every count
	openKey := func(m store.SoftwareModule) int {
		if m.Coverage != store.ModCovered {
			return 2*m.Open + 1
		}
		return 2 * m.Open
	}
	slices.SortStableFunc(ms, func(a, b store.SoftwareModule) int {
		var c int
		switch key {
		case "product":
			c = strings.Compare(strings.ToLower(a.Product()), strings.ToLower(b.Product()))
		case "version":
			c = strings.Compare(a.Version, b.Version)
		case "host":
			c = strings.Compare(a.Host, b.Host)
		case "path":
			c = strings.Compare(a.Path, b.Path)
		case "source":
			c = strings.Compare(a.SourceLabel(), b.SourceLabel())
		case "coverage": // not covered first
			c = cmp.Compare(btoi(a.Coverage == store.ModCovered), btoi(b.Coverage == store.ModCovered))
		case "open":
			c = cmp.Compare(openKey(a), openKey(b))
		default:
			c = cmp.Or(cmp.Compare(moduleWorstRank(a), moduleWorstRank(b)), cmp.Compare(b.Open, a.Open))
		}
		if desc {
			c = -c
		}
		return c
	})
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// modulesView is the Software modules page.
type modulesView struct {
	Rows                     []moduleRow
	Total                    int
	Covered, NotCovered      int
	HostsUnknown, HostsTotal int
}

// moduleView is the page of one module.
type moduleView struct {
	store.ModuleDetail
	HostURL string // the host page
	ListURL string // the module list on the software tab of the host
	Closed  int    // rows of the NVD match that are not open (state info); the open ones are in Open
}

// handleModules lists the software modules of all hosts in scope: programs that the host scanner found outside the package
// manager and that have a product identity and a version. The list grows with the fleet: it is sorted over all modules
// and cut to the page.
func (s *Server) handleModules(w http.ResponseWriter, r *http.Request, sess Session) {
	sc := s.scopeOf(sess.Identity).Store()
	ms, err := s.store.SoftwareModulesScoped(r.Context(), sc, "")
	if err != nil {
		s.log.Error("software modules", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	v := &modulesView{Total: len(ms)}
	for _, m := range ms {
		if m.Coverage == store.ModCovered {
			v.Covered++
		} else {
			v.NotCovered++
		}
	}
	lp := parseList(r.URL.Query(), modulesSpec)
	lp.Page = min(lp.Page, max((len(ms)+lp.Per-1)/lp.Per, 1))
	sortModules(ms, lp.Sort, lp.Desc)
	lo := min(lp.Offset(), len(ms))
	v.Rows = moduleRows(ms[lo:min(lo+lp.Per, len(ms))])
	if v.HostsUnknown, v.HostsTotal, err = s.store.LangUnknownHostsScoped(r.Context(), sc); err != nil {
		s.log.Error("software modules: hosts", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	d := s.base(sess, "Software modules")
	d.Modules = v
	d.List = lp.view(nil, len(ms))
	s.render(w, http.StatusOK, "modules", d)
}

// handleModule shows one module (the program at a path of a host) with its coverage and findings.
func (s *Server) handleModule(w http.ResponseWriter, r *http.Request, sess Session) {
	host, path := r.URL.Query().Get("host"), r.URL.Query().Get("path")
	det, ok, err := s.store.SoftwareModuleScoped(r.Context(), s.scopeOf(sess.Identity).Store(), host, path, r.URL.Query().Get("source"))
	if err != nil {
		s.log.Error("software module", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	if !ok {
		s.fail(w, sess, http.StatusNotFound, "No such software module.")
		return
	}
	d := s.base(sess, det.Product())
	mv := &moduleView{ModuleDetail: det, HostURL: hostPath(host), ListURL: hostPath(host) + "/software#modules"}
	for _, f := range det.NVD {
		if f.State != store.AssetAffected && f.State != store.AssetAssess {
			mv.Closed++
		}
	}
	d.Module = mv
	s.render(w, http.StatusOK, "module", d)
}
