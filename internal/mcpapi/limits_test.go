package mcpapi

import (
	"context"
	"net/http"
	"sync"
	"testing"

	"patchsight/internal/store"
)

// blockingStore holds every ListHostsPageScoped call until release is closed.
type blockingStore struct {
	Store
	entered chan struct{}
	release chan struct{}
}

func (b *blockingStore) ListHostsPageScoped(ctx context.Context, sc store.Scope, offset, limit int) ([]store.HostSummary, int, error) {
	b.entered <- struct{}{}
	<-b.release
	return b.Store.ListHostsPageScoped(ctx, sc, offset, limit)
}

func TestConcurrencyCap(t *testing.T) {
	b := &blockingStore{entered: make(chan struct{}, 16), release: make(chan struct{})}
	f := newFixture(t, func(o *Options) { b.Store = o.Store; o.Store = b })
	var wg sync.WaitGroup
	for i := 0; i < MaxInFlight; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f.rpc(t, uAll, "tools/call", map[string]any{"name": "list_hosts", "arguments": map[string]any{}})
		}()
	}
	for i := 0; i < MaxInFlight; i++ {
		<-b.entered
	}
	r := f.rpc(t, uAll, "tools/call", map[string]any{"name": "list_hosts", "arguments": map[string]any{}})
	if r.Status != http.StatusTooManyRequests {
		t.Errorf("beyond the cap: status %d, want 429", r.Status)
	}
	close(b.release)
	wg.Wait()
	if r := f.rpc(t, uAll, "tools/call", map[string]any{"name": "list_hosts", "arguments": map[string]any{}}); r.Status != 200 {
		t.Errorf("after release: status %d", r.Status)
	}
}

func TestBatchRejected(t *testing.T) {
	f := newFixture(t, nil)
	for _, body := range []string{
		`[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]`,
		"  \n[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"},{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}]",
	} {
		if r := f.post(t, uAll, []byte(body), "MCP-Protocol-Version", "2025-03-26"); r.Status != http.StatusBadRequest {
			t.Errorf("batch %q: status %d, want 400", body, r.Status)
		}
	}
	if r := f.rpc(t, uAll, "tools/list", nil); r.Status != 200 {
		t.Errorf("single request: status %d", r.Status)
	}
}
