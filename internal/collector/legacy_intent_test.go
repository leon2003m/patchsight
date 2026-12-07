package collector

import (
	"context"
	"strings"
	"testing"

	"patchsight/internal/store"
)

// Intent of the old-key fallback: a host whose agent still reports the pre-rename
// patchwarden.* keys is never silently shown as a healthy, empty host. It is either read
// (the fallback) or listed as not inventoried (no fallback): both are visible to the admin.
func TestLegacyOnlyHostIsNeverSilentlyHealthy(t *testing.T) {
	e := newStaleEnv(t)
	vals := map[string]string{}
	for k, v := range e.src.values {
		if rest, ok := strings.CutPrefix(k, "1-patchsight."); ok {
			k = "1-patchwarden." + rest
		}
		vals[k] = v
	}
	e.src.values = vals
	ctx := context.Background()
	if err := e.c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	hs, err := e.st.ListHosts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	un, err := e.st.ListUninventoriedScoped(ctx, store.AllScope)
	if err != nil {
		t.Fatal(err)
	}
	read := len(hs) == 1 && hs[0].Packages == 1
	flagged := len(hs) == 0 && len(un) == 1 && un[0].Name == "web1"
	// With no PatchSight item on any host the item read is suspect: the host then stays in the
	// inventory as unknown (nothing read, coverage not OK), which is just as visible.
	unknown := len(hs) == 1 && hs[0].Packages == 0 && hs[0].Coverage.OriginState != store.StateOK
	if !read && !flagged && !unknown {
		t.Fatalf("legacy-only host neither read nor flagged: hosts=%+v uninventoried=%+v", hs, un)
	}
}
