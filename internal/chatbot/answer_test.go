package chatbot

import (
	"testing"

	"patchsight/internal/llm"
	"patchsight/internal/store"
)

func TestVerdictUsesHostVersionOrder(t *testing.T) {
	p := llm.ArticleProduct{Name: "zlib", Fixed: "1.2"}
	// an Alpine _rc build is older than the fix; the dpkg order would call it newer
	if _, possible := verdict("1.2_rc1", p, store.VersionOrderForOS("alpine")); !possible {
		t.Error("alpine 1.2_rc1 is below 1.2: possibly affected")
	}
	if _, possible := verdict("1.2_rc1", p, nil); possible {
		t.Error("an unknown family keeps the dpkg order")
	}
	// an RPM caret build is older than the later segment
	if _, possible := verdict("2.0^20240101", llm.ArticleProduct{Name: "x", Fixed: "2.0.1"}, store.VersionOrderForOS("rocky")); !possible {
		t.Error("rpm 2.0^20240101 is below 2.0.1: possibly affected")
	}
}
