package web

import (
	"html/template"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// Generic mechanism for server-side sorted, paged tables: one whitelist of
// sort columns per table (listSpec), one parser (parseList), one view model
// (ListView) rendered by the templates "sorthead", "sortbar", "pagesize" and
// "pager" (templates/pager.html). A paged table is never sorted client-side
// (the sort would only reorder the visible page): its <table> carries
// data-serversort, which sortable.js leaves alone.

// pageSizes is the whitelist of the "Items per page" selector (query param per).
var pageSizes = []int{5, 10, 25, 50, 100, 250, 500}

// maxListPage bounds the page number (an offset of a huge page is no use).
const maxListPage = 100000

// listCol is one sortable column. Key is the whitelisted ?sort= value ("" = not sortable).
type listCol struct {
	Key, Label string
	Title      string // tooltip of the header
	Num        bool   // right-aligned numeric column
	DescFirst  bool   // the first click sorts descending (counts, ages)
	BarOnly    bool   // a sort key that is no column: shown in the sort bar only
	NoSort     bool   // a link or button column: no sort, header class nosort (the rule test skips it)
}

// listSpec describes one paged table.
type listSpec struct {
	Path    string
	Cols    []listCol
	DefSort string // column of the order without ?sort=
	DefDesc bool
	DefPer  int // default page size, one of pageSizes
}

// listParams are the validated sort/page parameters of a request.
type listParams struct {
	spec     listSpec
	Sort     string
	Desc     bool
	Explicit bool // ?sort= named a known column
	perSet   bool // ?per= named a valid page size
	Per      int
	Page     int
}

// Offset is the first row of the page.
func (p listParams) Offset() int { return (p.Page - 1) * p.Per }

// parseList validates sort, dir, per and page of the query. Unknown values
// fall back to the defaults; they never reach SQL.
func parseList(q url.Values, spec listSpec) listParams {
	p := listParams{spec: spec, Sort: spec.DefSort, Desc: spec.DefDesc, Per: spec.DefPer}
	if p.Per == 0 {
		p.Per = 25
	}
	if i := slices.IndexFunc(spec.Cols, func(c listCol) bool { return c.Key != "" && c.Key == q.Get("sort") }); i >= 0 {
		c := spec.Cols[i]
		p.Sort, p.Explicit, p.Desc = c.Key, true, c.DescFirst
		switch q.Get("dir") {
		case "asc":
			p.Desc = false
		case "desc":
			p.Desc = true
		}
	}
	if q.Get(phoneParam) == "1" && p.Per > phonePageSize { // a phone, and no explicit page size: the short default
		p.Per = phonePageSize
	}
	if n, err := strconv.Atoi(q.Get("per")); err == nil && slices.Contains(pageSizes, n) {
		p.Per, p.perSet = n, true
	}
	n, _ := strconv.Atoi(q.Get("page"))
	p.Page = min(max(n, 1), maxListPage)
	return p
}

// DirName is "asc" or "desc".
func (p listParams) DirName() string {
	if p.Desc {
		return "desc"
	}
	return "asc"
}

// listHead is one rendered column header.
type listHead struct {
	Label string
	Title string
	Num   bool
	URL   template.URL
	Aria  string // ascending, descending or "" (not the sort column)
	Arrow string
	// NoSort: a column with nothing to order by (a link or button column); plain header, class nosort.
	NoSort bool
	// BarOnly: a sort key without a column of its own; only the sort bar shows it.
	BarOnly bool
}

type listPerOpt struct {
	N   int
	Sel bool
}

type listField struct{ Name, Value string }

// ListView is what the templates of a paged table need.
type ListView struct {
	Path        string
	Heads       []listHead
	HasBarOnly  bool // some sort keys are no column: the page may show them with the "sortmore" template
	Total       int
	Page, Pages int
	// First and Last are the numbers of the first and the last row of the page
	// (both 0 without rows): "1-25 of 992".
	First, Last      int
	PrevURL, NextURL template.URL
	PerOpts          []listPerOpt
	Hidden           []listField  // filters + sort + dir kept by the page-size form
	Sticky           []listField  // sort, dir and per kept by a filter form
	firstURL         template.URL // page 1 with the same sort
	// PerName and Anchor serve pages with several tables: the name of the
	// page-size parameter ("" = per) and the fragment the page-size form returns to.
	PerName, Anchor string
	// Touched: the request names a sort, a page or a page size of this table (a folded table opens then).
	Touched bool
}

// view builds the view model. filters are the other query params (q, kind, ...)
// that every link keeps; empty values are dropped.
func (p listParams) view(filters url.Values, total int) *ListView {
	v := &ListView{Path: p.spec.Path, Total: total, Page: p.Page, Pages: max((total+p.Per-1)/p.Per, 1), Touched: p.Explicit || p.Page > 1 || p.perSet}
	if total > 0 && p.Offset() < total {
		v.First, v.Last = p.Offset()+1, min(p.Offset()+p.Per, total)
	}
	link := func(sort string, desc bool, page int) template.URL {
		u := url.Values{}
		for k, vs := range filters {
			for _, x := range vs {
				if x != "" {
					u.Add(k, x)
				}
			}
		}
		if sort != "" {
			u.Set("sort", sort)
			u.Set("dir", map[bool]string{false: "asc", true: "desc"}[desc])
		}
		if p.Per != p.spec.DefPer {
			u.Set("per", strconv.Itoa(p.Per))
		}
		if page > 1 {
			u.Set("page", strconv.Itoa(page))
		}
		if len(u) == 0 {
			return template.URL(p.spec.Path) // #nosec G203 -- fixed local path
		}
		return template.URL(p.spec.Path + "?" + u.Encode()) // #nosec G203 -- fixed local path, values query-encoded
	}
	sortKey := ""
	if p.Explicit {
		sortKey = p.Sort
	}
	v.firstURL = link(sortKey, p.Desc, 1)
	for _, c := range p.spec.Cols {
		v.HasBarOnly = v.HasBarOnly || c.BarOnly
	}
	for _, c := range p.spec.Cols {
		h := listHead{Label: c.Label, Title: c.Title, Num: c.Num, NoSort: c.NoSort, BarOnly: c.BarOnly}
		switch {
		case c.Key == "":
			// a column that is not sortable: plain header
		case c.Key == p.Sort:
			// the active column (also in the default order): a click reverses it
			h.URL = link(c.Key, !p.Desc, 1)
			h.Aria, h.Arrow = "ascending", "▲"
			if p.Desc {
				h.Aria, h.Arrow = "descending", "▼"
			}
		default:
			h.URL = link(c.Key, c.DescFirst, 1)
		}
		v.Heads = append(v.Heads, h)
	}
	if p.Page > 1 {
		v.PrevURL = link(sortKey, p.Desc, p.Page-1)
	}
	if p.Page < v.Pages {
		v.NextURL = link(sortKey, p.Desc, p.Page+1)
	}
	for _, n := range pageSizes {
		v.PerOpts = append(v.PerOpts, listPerOpt{N: n, Sel: n == p.Per})
	}
	for k, vs := range filters {
		for _, x := range vs {
			if x != "" {
				v.Hidden = append(v.Hidden, listField{k, x})
			}
		}
	}
	if sortKey != "" {
		v.Hidden = append(v.Hidden, listField{"sort", sortKey}, listField{"dir", p.DirName()})
	}
	if sortKey != "" {
		v.Sticky = append(v.Sticky, listField{"sort", sortKey}, listField{"dir", p.DirName()})
	}
	if p.Per != p.spec.DefPer {
		v.Sticky = append(v.Sticky, listField{"per", strconv.Itoa(p.Per)})
	}
	slices.SortFunc(v.Hidden, func(a, b listField) int {
		return strings.Compare(a.Name+"\x00"+a.Value, b.Name+"\x00"+b.Value)
	})
	return v
}

// kindURL is a link to the first page with the given filters, keeping the sort
// and page size (the kind segments of /packages).
func (p listParams) kindURL(filters url.Values) template.URL {
	return p.view(filters, 0).firstURL
}
