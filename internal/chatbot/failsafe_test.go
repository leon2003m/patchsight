package chatbot

import (
	"strings"
	"testing"

	"patchsight/internal/llm"
)

// A tag like "latest" has no place in a version order, and "v1.2.3" is version 1.2.3.
func TestVerdictNonNumericVersions(t *testing.T) {
	p := llm.ArticleProduct{Name: "x", Fixed: "1.3.0"}
	for _, v := range []string{"latest", "stable", "bookworm", "v1.2.3", "V1.2.3"} {
		if text, possible := verdict(v, p, nil); !possible {
			t.Errorf("%s: %s", v, text)
		}
	}
	if text, possible := verdict("v1.4.0", p, nil); possible {
		t.Errorf("v1.4.0: %s", text)
	}
	if text, possible := verdict("1.2.3", llm.ArticleProduct{Name: "x", Fixed: "v1.3.0"}, nil); !possible {
		t.Errorf("fixed with v: %s", text)
	}
	if text, possible := verdict("1.2.3", llm.ArticleProduct{Name: "x", Fixed: "latest"}, nil); !possible {
		t.Errorf("fixed latest: %s", text)
	}
	if text, possible := verdict("v1.2.3", llm.ArticleProduct{Name: "x", Affected: "< 1.3.0"}, nil); !possible || !strings.Contains(text, "version range") {
		t.Errorf("range with v: %s", text)
	}
}

// A failing AI extraction keeps the CVE ids that the text itself names.
func TestArticleExtractionFailureKeepsTextCVEs(t *testing.T) {
	h, _ := articleHarness(t, "<p>A hole: CVE-2026-1000</p>", `not json`)
	m := ask(t, h)
	for _, w := range []string{"CVE ids found in the text: 1", "AI product extraction failed", "CVE-2026-1000: AFFECTED", "alpha-web"} {
		if !strings.Contains(m.Body, w) {
			t.Errorf("lacks %q:\n%s", w, m.Body)
		}
	}
}
