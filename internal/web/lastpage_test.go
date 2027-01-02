package web

import (
	"errors"
	"testing"
)

func TestLastPage(t *testing.T) {
	calls := 0
	fetch := func() (string, error) { calls++; return "last", nil }
	cases := []struct {
		name        string
		err         error
		rows, total int
		wantPg      string
		wantPage    int
		wantCalls   int
	}{
		{"rows present", nil, 3, 30, "first", 5, 0},
		{"empty list", nil, 0, 0, "first", 5, 0},
		{"read error", errors.New("x"), 0, 30, "first", 5, 0},
		{"past the end", nil, 0, 25, "last", 3, 1},
		{"exact multiple", nil, 0, 20, "last", 2, 1},
	}
	for _, c := range cases {
		calls = 0
		lp := listParams{Page: 5, Per: 10}
		pg, err := lastPage(&lp, "first", c.err, c.rows, c.total, fetch)
		if pg != c.wantPg || lp.Page != c.wantPage || calls != c.wantCalls || (err != nil) != (c.err != nil) {
			t.Errorf("%s: pg=%q page=%d calls=%d err=%v", c.name, pg, lp.Page, calls, err)
		}
	}
}
