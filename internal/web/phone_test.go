package web

import (
	"net/http"
	"strings"
	"testing"
)

func withHeaders(h http.Header, kv ...string) http.Header {
	c := h.Clone()
	for i := 0; i+1 < len(kv); i += 2 {
		c.Set(kv[i], kv[i+1])
	}
	return c
}

// Below 700 px (a phone) the default page size is 25. The server sees a phone by the
// client hint or the User-Agent; the desktop default stays, an explicit per= wins, and a
// reserved key sent by a client does nothing.
func TestPhoneDefaultPageSize(t *testing.T) {
	t.Parallel()
	e := locationEnv(t)
	sel := func(h http.Header, path string) string {
		body := do(e, "GET", path, h, nil).Body.String()
		i := strings.Index(body, `class="pagesize"`)
		if i < 0 {
			return ""
		}
		body = body[i:]
		body = body[:strings.Index(body, "</select>")]
		for _, o := range strings.Split(body, "<option ") {
			if strings.Contains(o, "selected") {
				return o
			}
		}
		return ""
	}
	cases := []struct {
		name string
		h    http.Header
		path string
		want string
	}{
		{"desktop", viewer, "/vulns", `value="25"`},
		{"hint phone", withHeaders(viewer, "Sec-CH-UA-Mobile", "?1"), "/vulns", `value="25"`},
		{"user agent phone", withHeaders(viewer, "User-Agent", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1"), "/vulns", `value="25"`},
		{"hint says desktop", withHeaders(viewer, "Sec-CH-UA-Mobile", "?0", "User-Agent", "Mobile"), "/vulns", `value="25"`},
		{"explicit per wins", withHeaders(viewer, "Sec-CH-UA-Mobile", "?1"), "/vulns?per=250", `value="250"`},
		{"client key ignored", viewer, "/vulns?_ph=1", `value="25"`},
	}
	for _, c := range cases {
		if got := sel(c.h, c.path); !strings.Contains(got, c.want) {
			t.Errorf("%s: selected option %q, want %s", c.name, got, c.want)
		}
	}
}

// The history lists (their parameters have a prefix) get the phone default too.
func TestPhoneDefaultPageSizeOnHistoryLists(t *testing.T) {
	t.Parallel()
	e := newHistEnv(t)
	e.upgradeAll(t, 11)
	wk := e.base.AddDate(0, 0, 11).Format("2006-01-02")
	phone := withHeaders(histG, "Sec-CH-UA-Mobile", "?1")
	for _, path := range []string{"/history/changes?week=" + wk, "/history/trends"} {
		body := do(e.env, "GET", path, phone, nil).Body.String()
		i := strings.Index(body, `class="pagesize"`)
		if i < 0 {
			t.Fatalf("%s has no page size selector", path)
		}
		sel := body[i : i+strings.Index(body[i:], "</select>")]
		if !strings.Contains(sel, `<option value="25" selected>`) {
			t.Errorf("%s: the phone default is not 25: %s", path, sel)
		}
		desk := do(e.env, "GET", path, histG, nil).Body.String()
		j := strings.Index(desk, `class="pagesize"`)
		dsel := desk[j : j+strings.Index(desk[j:], "</select>")]
		if !strings.Contains(dsel, `<option value="25" selected>`) {
			t.Errorf("%s: the desktop default is 25 too: %s", path, dsel)
		}
	}
}
