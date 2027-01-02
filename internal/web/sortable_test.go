package web

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

var (
	tableOpen = regexp.MustCompile(`<table\b[^>]*>`)
	// the first row after a table start: either all <th> cells (a header row
	// sortable.js can use) or something else
	firstRow = regexp.MustCompile(`(?s)<table\b[^>]*>\s*(?:<t(?:head|body)[^>]*>\s*)?<tr\b[^>]*>(.*?)</tr>`)
)

// Every table in every template must have a header row of <th> cells only,
// because sortable.js makes exactly those tables sortable. A new table that
// breaks this (no header row, td in the header, opt-out) fails here.
func TestEveryTemplateTableIsSortable(t *testing.T) {
	t.Parallel()
	files, err := fs.Glob(templatesFS, "templates/*.html")
	if err != nil || len(files) == 0 {
		t.Fatal("no templates", err)
	}
	tables := 0
	for _, f := range files {
		b, _ := fs.ReadFile(templatesFS, f)
		src := string(b)
		opens := tableOpen.FindAllString(src, -1)
		tables += len(opens)
		for _, o := range opens {
			if strings.Contains(o, "nosort") {
				t.Errorf("%s: %s opts out of sorting", f, o)
			}
		}
		rows := firstRow.FindAllStringSubmatch(src, -1)
		if len(rows) != len(opens) {
			t.Errorf("%s: %d tables but %d with a first row", f, len(opens), len(rows))
		}
		for _, m := range rows {
			// a server-side sorted header row is rendered by the shared "sorthead"
			// partial (listing.go): its cells are <th> links
			if strings.Contains(m[1], `{{template "sorthead"`) {
				continue
			}
			// strip template actions, then every cell of the row must be a th
			cells := regexp.MustCompile(`\{\{.*?\}\}`).ReplaceAllString(m[1], "")
			if strings.Contains(cells, "<td") || !strings.Contains(cells, "<th") {
				t.Errorf("%s: header row is not all <th>: %.80s", f, m[1])
			}
		}
	}
	if tables < 20 {
		t.Errorf("only %d tables found, the scan is broken", tables)
	}
}

// The script is embedded, loaded by the layout (so by every page), and applies to
// every table without per-table markup.
func TestSortableScriptIsWiredIn(t *testing.T) {
	t.Parallel()
	js, err := fs.ReadFile(staticFS, "static/sortable.js")
	if err != nil {
		t.Fatal(err)
	}
	s := string(js)
	for _, want := range []string{`getElementsByTagName("table")`, `aria-sort`, `"ascending"`, `"descending"`, "naturalCompare", "a.idx - b.idx"} {
		if !strings.Contains(s, want) {
			t.Errorf("sortable.js lacks %q", want)
		}
	}
	lay, _ := fs.ReadFile(templatesFS, "templates/layout.html")
	if !strings.Contains(string(lay), `<script src="/static/sortable.js" defer></script>`) {
		t.Error("layout does not load sortable.js")
	}
	if strings.Contains(string(lay), "<script>") {
		t.Error("inline script is blocked by the CSP")
	}
}

func TestSortableServedUnderCSP(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	r := do(e, "GET", "/static/sortable.js", viewer, nil)
	if r.Code != 200 || !strings.Contains(r.Body.String(), "naturalCompare") {
		t.Fatalf("static script: %d", r.Code)
	}
	if csp := r.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self';") {
		t.Errorf("csp: %s", csp)
	}
}

// A template with a pager is a server-side paged table: every one of its
// sorted tables must use the shared sort headers (data-serversort plus the
// "sorthead" partial, or the "sortbar" for grouped lists), a page-size select,
// and must not leave sorting to the client, which would reorder one page only.
func TestPagedTablesUseServerSideSort(t *testing.T) {
	t.Parallel()
	files, _ := fs.Glob(templatesFS, "templates/*.html")
	paged := 0
	for _, f := range files {
		b, _ := fs.ReadFile(templatesFS, f)
		src := string(b)
		if !strings.Contains(src, `{{template "pager"`) {
			continue
		}
		paged++
		if !strings.Contains(src, `{{template "pagesize"`) {
			t.Errorf("%s: paged without the items-per-page select", f)
		}
		if !strings.Contains(src, `{{template "sorthead"`) && !strings.Contains(src, `{{template "sortbar"`) {
			t.Errorf("%s: paged without server-side sort headers", f)
		}
		if strings.Contains(src, `{{template "sorthead"`) && !strings.Contains(src, "data-serversort") {
			t.Errorf("%s: server-sorted table lacks data-serversort", f)
		}
		if strings.Contains(src, "reorders this page only") {
			t.Errorf("%s: still tells the user the sort is per page", f)
		}
	}
	if paged < 2 {
		t.Errorf("only %d paged templates found", paged)
	}
	js, _ := fs.ReadFile(staticFS, "static/sortable.js")
	if !strings.Contains(string(js), `data-serversort`) {
		t.Error("sortable.js does not skip server-sorted tables")
	}
}
