package web

import (
	"net/url"
	"patchsight/internal/testsupport/perffix"
	"regexp"
	"strings"
	"testing"
)

var (
	renderedTable = regexp.MustCompile(`(?s)<table\b([^>]*)>(.*?)</table>`)
	renderedRow   = regexp.MustCompile(`(?s)<tr\b[^>]*>(.*?)</tr>`)
	renderedTH    = regexp.MustCompile(`(?s)<th\b([^>]*)>(.*?)</th>`)
)

// knownUnsortable are the headers that still have no sort (page|header). The list may
// only shrink: a header that is not on it must be sortable, and an entry whose header
// became sortable must be removed. It is empty: every header is a sort.
var knownUnsortable = map[string]bool{}

// sortRuleNonPage are the GET routes that are expected not to be a 200 HTML page here
// (downloads, redirects, endpoints). Any other route that is not a page fails the test.
// The value is the status the route answers with in this fixture (no id, or a bare id, or no
// query), so a route that starts to fail differently is noticed too.
var sortRuleNonPage = map[string]int{
	"/confirmations/1":          404,
	"/crypto":                   301,
	"/crypto/endpoints/1":       301,
	"/cryptography/endpoints/1": 404,
	"/cryptography/library":     400,
	"/crypto/libraries":         301,
	"/crypto/library":           301,
	"/cves/1":                   404,
	"/cves/1/assessment":        302,
	"/cves/1/hosts":             302,
	"/cves/1/timeline":          404,
	"/history/cve":              302,
	"/history/package":          302,
	"/hosts/web1/assess":        404,
	"/hosts/web1/confirm":       400,
	"/hosts/web1/report":        200,
	"/module":                   404,
	"/package":                  400,
	"/package/history":          400,
	"/palette":                  303,
	"/skin":                     303,
	"/theme":                    303,
	"/vulns/assess":             404,
}

// The sorting rule cannot erode: on every page that lists data, every header of
// every table is a sort the user can use. A table the server sorts (data-serversort,
// paged) must give each header a sort link or the class nosort (a link or button
// column). A table the script sorts must have a header row of <th> only (sortable.js
// then adds a button to each header that is not nosort).
func TestEveryRenderedHeaderIsSortableOrNosort(t *testing.T) {
	t.Parallel()
	e := locationEnv(t)
	withProposal(t, e)
	_, csrf := login(t, e)
	_ = csrf
	pages := 0
	headers := 0
	seenGap := map[string]bool{}
	for _, rt := range e.srv.Routes() {
		if rt.Method != "GET" {
			continue
		}
		path := strings.NewReplacer("{name}", "web1", "{id}", "1", "{$}", "").Replace(rt.Path)
		if strings.Contains(path, "/static") || strings.Contains(path, "{") {
			continue
		}
		w := do(e, "GET", path, admin, nil)
		if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Type"), "html") {
			if want, ok := sortRuleNonPage[path]; !ok || want != w.Code {
				t.Errorf("%s: status %d, content type %q: not an HTML page and not the expected exception in sortRuleNonPage", path, w.Code, w.Header().Get("Content-Type"))
			}
			continue
		}
		pages++
		for _, extra := range []string{"", "?view=findings"} {
			if extra != "" && path != "/vulns" {
				continue
			}
			body := w.Body.String()
			if extra != "" {
				body = do(e, "GET", path+extra, admin, nil).Body.String()
			}
			for _, tb := range renderedTable.FindAllStringSubmatch(body, -1) {
				row := renderedRow.FindStringSubmatch(tb[2])
				if row == nil {
					continue
				}
				if strings.Contains(row[1], "<td") {
					t.Errorf("%s%s: table header row has a <td>: %.100s", path, extra, row[1])
				}
				server := strings.Contains(tb[1], "data-serversort")
				for _, th := range renderedTH.FindAllStringSubmatch(row[1], -1) {
					headers++
					nosort := strings.Contains(th[1], "nosort")
					link := strings.Contains(th[2], `class="sortlink"`)
					if server && !nosort && !link {
						label := strings.TrimSpace(regexp.MustCompile(`<[^>]*>`).ReplaceAllString(th[2], ""))
						key := path + extra + "|" + label
						seenGap[key] = true
						if !knownUnsortable[key] {
							t.Errorf("%s%s: header %q of a server-sorted table is neither a sort link nor nosort", path, extra, label)
						}
					}
				}
			}
		}
	}
	for k := range knownUnsortable {
		if !seenGap[k] {
			t.Errorf("%s is sortable now (or gone): remove it from knownUnsortable", k)
		}
	}
	if pages < 8 || headers < 40 {
		t.Errorf("only %d pages and %d headers checked: the scan is broken", pages, headers)
	}
}

// The host tabs on a filled fixture: every header of every table is a sort link, a
// script-sorted plain header, or nosort, and each tab really shows a table.
func TestHostTabHeadersAreSortableOrNosort(t *testing.T) {
	cfg := perffix.Small()
	cfg.Hosts = 4
	st, fl := perfStore(t, cfg)
	e := perfServer(t, st)
	admin := hdr("a@x", "patchsight-admin")
	for _, host := range []string{fl.SampleHost, fl.SampleHostWithImages} {
		for _, tab := range []string{"/vulns", "/software", "/containers", "/facts"} {
			p := "/hosts/" + url.PathEscape(host) + tab
			w := do(e, "GET", p, admin, nil)
			if w.Code != 200 {
				t.Errorf("%s: status %d", p, w.Code)
				continue
			}
			tables := renderedTable.FindAllStringSubmatch(w.Body.String(), -1)
			if len(tables) == 0 && !(tab == "/containers" && host == fl.SampleHost) {
				t.Errorf("%s: no table rendered, the rule is not checked here", p)
			}
			for _, tb := range tables {
				row := renderedRow.FindStringSubmatch(tb[2])
				if row == nil {
					continue
				}
				server := strings.Contains(tb[1], "data-serversort")
				for _, th := range renderedTH.FindAllStringSubmatch(row[1], -1) {
					if server && !strings.Contains(th[1], "nosort") && !strings.Contains(th[2], `class="sortlink"`) {
						t.Errorf("%s: header %q is neither a sort link nor nosort", p, th[2])
					}
				}
			}
		}
	}
}
