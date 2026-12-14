package llm

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseArticleEdges(t *testing.T) {
	many := func(n int, item string) string {
		return "[" + strings.TrimSuffix(strings.Repeat(item+",", n), ",") + "]"
	}
	tests := []struct {
		name    string
		raw     string
		wantErr bool
		cves    []string
		prods   int
	}{
		{"empty lists", `{"cves":[],"products":[]}`, false, []string{}, 0},
		{"dedupe and upper", `{"cves":["cve-2024-1234","CVE-2024-1234","CVE-2023-99999"],"products":[]}`, false, []string{"CVE-2024-1234", "CVE-2023-99999"}, 0},
		{"not json", `hello`, true, nil, 0},
		{"empty input", ``, true, nil, 0},
		{"trailing data", `{"cves":[],"products":[]} {}`, true, nil, 0},
		{"unknown field", `{"cves":[],"products":[],"x":1}`, true, nil, 0},
		{"null cves", `{"cves":null,"products":[]}`, true, nil, 0},
		{"missing products", `{"cves":[]}`, true, nil, 0},
		{"short cve number", `{"cves":["CVE-2024-123"],"products":[]}`, true, nil, 0},
		{"cve with suffix", `{"cves":["CVE-2024-1234 "],"products":[]}`, true, nil, 0},
		{"ten cves ok", `{"cves":` + many(10, `"CVE-2024-1234"`) + `,"products":[]}`, false, []string{"CVE-2024-1234"}, 0},
		{"eleven cves", `{"cves":` + many(11, `"CVE-2024-1234"`) + `,"products":[]}`, true, nil, 0},
		{"eleven products", `{"cves":[],"products":` + many(11, `{"name":"nginx","affected":"","fixed":""}`) + `}`, true, nil, 0},
		{"product ok", `{"cves":[],"products":[{"name":"gitlab ce","affected":">= 9.2.0, < 11.0.0","fixed":"11.0.1"}]}`, false, []string{}, 1},
		{"product empty ranges", `{"cves":[],"products":[{"name":"nginx","affected":"","fixed":""}]}`, false, []string{}, 1},
		{"five word name", `{"cves":[],"products":[{"name":"a b c d e","affected":"","fixed":""}]}`, true, nil, 0},
		{"name leading dot", `{"cves":[],"products":[{"name":".x","affected":"","fixed":""}]}`, true, nil, 0},
		{"name with quote", `{"cves":[],"products":[{"name":"x\";drop","affected":"","fixed":""}]}`, true, nil, 0},
		{"name too long", `{"cves":[],"products":[{"name":"` + strings.Repeat("a", 61) + `","affected":"","fixed":""}]}`, true, nil, 0},
		{"affected bad char", `{"cves":[],"products":[{"name":"x","affected":"<1.0; rm","fixed":""}]}`, true, nil, 0},
		{"affected too long", `{"cves":[],"products":[{"name":"x","affected":"` + strings.Repeat("1", 101) + `","fixed":""}]}`, true, nil, 0},
		{"fixed with space", `{"cves":[],"products":[{"name":"x","affected":"","fixed":"1.0 beta"}]}`, true, nil, 0},
		{"fixed too long", `{"cves":[],"products":[{"name":"x","affected":"","fixed":"` + strings.Repeat("1", 61) + `"}]}`, true, nil, 0},
		{"one bad product voids all", `{"cves":["CVE-2024-1234"],"products":[{"name":"x","affected":"","fixed":""},{"name":"","affected":"","fixed":""}]}`, true, nil, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseArticle(tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("want error, got %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got.CVEs, tc.cves) || len(got.Products) != tc.prods {
				t.Fatalf("got %+v", got)
			}
		})
	}
}

func TestBuildArticlePrompt(t *testing.T) {
	p, err := buildArticlePrompt("text \"quoted\"\nline")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(p, "BEGIN ") != 1 || strings.Count(p, "END ") != 1 {
		t.Fatalf("bad prompt %q", p)
	}
	p2, _ := buildArticlePrompt("text")
	if p == p2 {
		t.Fatal("prompts differ in text and nonce")
	}
}
