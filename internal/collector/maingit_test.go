package collector

import (
	"context"
	"strings"
	"testing"
	"time"
)

const gitItemValue = "#pw-v1 git\n" +
	"/opt/mailcow-dockerized\thttps://deploy:hunter2@github.com/mailcow/mailcow-dockerized.git\t0123456789abcdef0123456789abcdef01234567\t2024-12\n" +
	"/srv/bad\thttps://github.com/o/r\tnot-a-hash\t\n"

// The git checkouts of a host are stored without credentials. A host with an old list, or without the item,
// gets no new data. A line that cannot be read is skipped.
func TestGitCheckoutsIngest(t *testing.T) {
	ctx := context.Background()
	e := newCryptoEnv(t, map[string]bool{"3-" + KeyGit: true, "4-" + KeyGit: true})
	e.c.CryptoAgent = false
	e.c.GitCheckouts = true
	e.src.values["1-"+KeyGit] = gitItemValue
	e.src.values["2-"+KeyGit] = gitItemValue
	e.once()
	got, err := e.st.GitCheckouts(ctx, "web1")
	if err != nil || len(got) != 1 {
		t.Fatalf("web1: %+v %v", got, err)
	}
	if got[0].Remote != "https://github.com/mailcow/mailcow-dockerized.git" || strings.Contains(got[0].Remote, "hunter2") || got[0].Describe != "2024-12" {
		t.Errorf("checkout: %+v", got[0])
	}
	for _, h := range []string{"web3", "web4"} {
		if g, _ := e.st.GitCheckouts(ctx, h); len(g) != 0 {
			t.Errorf("%s has no item, got %+v", h, g)
		}
	}
	// the host reports "git not installed": the list is cleared
	e.src.values["1-"+KeyGit] = "#pw-v1 git\n@absent\n"
	e.now = e.now.Add(time.Minute)
	e.once()
	if g, _ := e.st.GitCheckouts(ctx, "web1"); len(g) != 0 {
		t.Errorf("after @absent: %+v", g)
	}
}
