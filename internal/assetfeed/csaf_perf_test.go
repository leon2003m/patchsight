package assetfeed

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// Many matching products times many vulnerabilities must not multiply: the work
// follows the status lists of each vulnerability.
func TestParseCSAFDocManyProductsManyVulns(t *testing.T) {
	const n = 30000
	var b strings.Builder
	b.WriteString(`{"document":{"csaf_version":"2.0","tracking":{"id":"BIG"}},"product_tree":{"full_product_names":[`)
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"product_id":"P%d","name":"gate","product_identification_helper":{"cpe":"cpe:2.3:a:acme:gate:1.%d:*:*:*:*:*:*:*"}}`, i, i)
	}
	b.WriteString(`]},"vulnerabilities":[`)
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		if i < 100 {
			fmt.Fprintf(&b, `{"cve":"CVE-2026-%d","product_status":{"known_affected":["P%d"]}}`, 10000+i, i)
		} else {
			fmt.Fprintf(&b, `{"cve":"CVE-2026-%d","product_status":{"known_not_affected":["P%d"]}}`, 10000+i, i)
		}
	}
	b.WriteString(`]}`)
	start := time.Now()
	ms, err := parseCSAFDoc([]byte(b.String()), map[string]bool{"cpe:acme:gate": true})
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 100 {
		t.Errorf("matches: %d", len(ms))
	}
	if d := time.Since(start); d > 2*time.Second && !raceEnabled {
		t.Errorf("took %v", d)
	}
}
