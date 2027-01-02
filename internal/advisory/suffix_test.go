package advisory

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"patchsight/internal/store"
)

func TestSuffixInAdvisoryIsUndecided(t *testing.T) {
	const finding, review, none = "finding", "review", "none"
	for _, c := range []struct {
		ver, rng, patched, want string
	}{
		{"2.4.6", "< 2.4.6-p3", "", review},
		{"2.4.6", "< 2.4.6-p3", "2.4.6-p3", review},
		{"1.24.0", "< 1.24.0-2", "1.24.0-2", review},
		{"2.4.6", ">= 2.4.6-p1, < 2.5.0", "", review},
		{"2.4.6", "all", "2.4.6-p3", review},
		{"2.4.5", "< 2.4.6-p3", "2.4.6-p3", finding}, // the numbers decide
		{"2.4.7", "< 2.4.6-p3", "2.4.6-p3", none},
		{"2.4.7", "all", "2.4.6-p3", none},
		{"2.4.6", ">= 2.5.0, < 2.4.6-p3", "", none}, // excluded by the other part
		{"2.4.6", "< 2.4.6-rc1", "2.4.6-rc1", none}, // a real pre-release
	} {
		adv := store.Advisory{GHSA: "GHSA-aaaa-bbbb-cccc", Vulns: []store.AdvisoryVuln{{Range: c.rng, Patched: c.patched}}}
		fs, rs := MatchApp(store.AppInstance{Host: "h", Name: "a/b", Version: c.ver}, []store.Advisory{adv})
		got := none
		switch {
		case len(fs) > 0:
			got = finding
		case len(rs) > 0:
			got = review
		}
		if got != c.want {
			t.Errorf("%s in %q (patched %q): got %s, want %s", c.ver, c.rng, c.patched, got, c.want)
		}
	}
}

// pagedAPI serves pages pages of a list; the entry of page n is version 1.n.0.
func pagedAPI(t *testing.T, pages int) *Client {
	t.Helper()
	var srv *httptest.Server
	c, srv := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("page"))
		n = max(n, 1)
		if n < pages {
			w.Header().Set("Link", `<`+srv.URL+r.URL.Path+`?per_page=100&page=`+strconv.Itoa(n+1)+`>; rel="next"`)
		}
		v := "1." + strconv.Itoa(n) + ".0"
		_, _ = io.WriteString(w, `[{"tag_name":"`+v+`","name":"`+v+`"}]`)
	}), "")
	return c
}

func TestReleaseAndTagListsArePaginated(t *testing.T) {
	ctx := context.Background()
	c := pagedAPI(t, 3)
	if rels, err := c.Releases(ctx, "o/r"); err != nil || len(rels) != 3 || rels[2].Tag != "1.3.0" {
		t.Errorf("releases: %+v %v", rels, err)
	}
	if tags, err := c.Tags(ctx, "o/r"); err != nil || len(tags) != 3 || highestStable(tags) != "1.3.0" {
		t.Errorf("tags: %v %v", tags, err)
	}
	long := pagedAPI(t, maxListPages+1)
	if rels, err := long.Releases(ctx, "o/r"); !errors.Is(err, ErrIncomplete) || rels != nil {
		t.Errorf("too many releases: %d %v", len(rels), err)
	}
	if tags, err := long.Tags(ctx, "o/r"); !errors.Is(err, ErrIncomplete) || tags != nil {
		t.Errorf("too many tags: %d %v", len(tags), err)
	}
}

func TestIncompleteListIsNotACurrentRelease(t *testing.T) {
	ctx := context.Background()
	pol := detectPolicy
	pol.Apps = map[string]string{"acme/app": "acme/app"}
	st, clock := detectStore(t, pol, appSnap("h1", "acme/app", "1.0.0"))
	gh := &fakeRel{rels: []Release{{Tag: "1.0.0"}}}
	u := updater(st, gh, clock)
	u.Once(ctx)
	rels, err := st.Releases(ctx)
	if err != nil || rels["acme/app"].LastOK == "" {
		t.Fatalf("first check: %+v %v", rels, err)
	}
	gh.err = ErrIncomplete
	*clock = clock.Add(2 * time.Hour)
	u.Once(ctx)
	if rels, err = st.Releases(ctx); err != nil || rels["acme/app"].Latest != "1.0.0" || rels["acme/app"].LastOK != "" {
		t.Errorf("after an incomplete list: %+v %v", rels["acme/app"], err)
	}
}
