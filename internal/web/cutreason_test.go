package web

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
)

// The host page names the real reason of each incomplete item, one sentence per item, and keeps the old
// general text only for an item without a stored reason.
func TestHostPageNamesTheCutReason(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	files, lang := "patchsight.unmanaged.files", "patchsight.lang"
	snap := []store.HostSnapshot{{
		Name: "web1", ZabbixID: "1", PackagesAt: time.Now(),
		Truncated: []string{files, lang},
		Cuts:      []store.ItemCut{{Item: files, Code: store.CutAgentCap, N: 200}, {Item: files, Code: store.CutBadLines, N: 3}},
	}}
	if err := e.st.ReplaceSnapshot(context.Background(), snap); err != nil {
		t.Fatal(err)
	}
	body := do(e, "GET", "/hosts/web1", viewer, nil).Body.String()
	for _, want := range []string{"stopped at its cap after 200 paths", "3 lines could not be read", "stored before the reasons existed"} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	// the old text that lists every cause is gone for the item with a reason
	if n := strings.Count(body, "stored before the reasons existed"); n != 1 {
		t.Errorf("fallback text shown %d times, want 1 (language packages only)", n)
	}
}

func TestCutTextsEveryCode(t *testing.T) {
	for _, code := range []string{store.CutZabbixLimit, store.CutTooLarge, store.CutAgentCap, store.CutAgentTime, store.CutUnreadableCap,
		store.CutDecode, store.CutNoHeader, store.CutAgentFailed, store.CutRejected, store.CutBadLines, store.CutUnreadable, store.CutEmptyList, store.CutAbsent, store.CutRootHelper} {
		got := cutTexts("k", []store.ItemCut{{Item: "k", Code: code, N: 1}, {Item: "other", Code: code}})
		if len(got) != 1 || len(got[0]) < 30 {
			t.Errorf("%s: %q", code, got)
		}
	}
	if got := cutTexts("k", nil); got != nil {
		t.Errorf("%q", got)
	}
}
