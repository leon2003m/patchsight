package web

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The phone layout (static/labels.js, stacked cards in style.css) only works for
// tables whose first row holds nothing but header cells: labels.js copies the
// header text to every cell as data-label. A table without such a header row
// would overflow a 390 px screen, so every template table must have one.
func TestTemplateTablesHaveHeaderRow(t *testing.T) {
	t.Parallel()
	tableRe := regexp.MustCompile(`<table[^>]*>`)
	rowRe := regexp.MustCompile(`(?s)<tr[^>]*>(.*?)</tr>`)
	files, err := filepath.Glob("templates/*.html")
	if err != nil || len(files) == 0 {
		t.Fatalf("no templates found: %v", err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		for _, loc := range tableRe.FindAllStringIndex(s, -1) {
			m := rowRe.FindStringSubmatch(s[loc[1]:])
			first := ""
			if m != nil {
				first = m[1]
			}
			hasHead := strings.Contains(first, "<th") || strings.Contains(first, "sorthead")
			if !hasHead || strings.Contains(first, "<td") {
				t.Errorf("%s: %s has no header-only first row, so it gets no phone card layout", f, s[loc[0]:loc[1]])
			}
		}
	}
}

// The Panel look must not override the stacked card padding of tables on phones.
func TestPanelKeepsPhoneCardPadding(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("static/skin-panel.css")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `:root[data-skin="panel"] table.st tr + tr > td { padding: 0; }`) {
		t.Error("skin-panel.css lost the phone card padding override for table.st cells")
	}
}
