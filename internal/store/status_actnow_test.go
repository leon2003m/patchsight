package store

import (
	"context"
	"testing"
)

func actNowOf(t *testing.T, e *propEnv, host string) *int {
	t.Helper()
	hs, err := e.s.HostStatus(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hs {
		if h.Name == host {
			return h.ActNow
		}
	}
	t.Fatalf("no host %q", host)
	return nil
}

func TestHostStatusActNow(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t) // hosts a, b
	ctx := context.Background()

	// Unknown before the first scan: nil, not zero.
	if got := actNowOf(t, e, "a"); got != nil {
		t.Fatalf("before the first scan: %d", *got)
	}

	if err := e.s.ReplaceKEV(ctx, []KEVRow{{CVE: "CVE-KEV", DateAdded: "2026-01-01"}}, "2026-11-01"); err != nil {
		t.Fatal(err)
	}
	if err := e.s.ReplaceEPSS(ctx, []EPSSRow{{CVE: "CVE-EPSS", Score: 0.95, Percentile: 0.99}, {CVE: "CVE-LOWEPSS", Score: 0.001, Percentile: 0.1}}, "2026-11-01"); err != nil {
		t.Fatal(err)
	}

	// A clean scan is a real zero.
	e.scan(t, "b")
	if got := actNowOf(t, e, "b"); got == nil || *got != 0 {
		t.Fatalf("clean scan: %v", got)
	}

	e.scan(t, "a",
		fnd("CVE-CRIT-FIX", "CRITICAL", "2"),  // counts: fixable critical
		fnd("CVE-CRIT-NOFIX", "CRITICAL", ""), // no fix: does not count
		fnd("CVE-KEV", "HIGH", "2"),           // counts: fixable, KEV
		fnd("CVE-EPSS", "MEDIUM", "2"),        // counts: fixable, high EPSS
		fnd("CVE-LOWEPSS", "MEDIUM", "2"),     // low EPSS: does not count
		fnd("CVE-HIGH-FIX", "HIGH", "2"),      // plain high: does not count
		fnd("CVE-ASSESSED", "CRITICAL", "2"),  // counts until assessed
	)
	// The scan made a proposal that nobody ran: the alert stays.
	if got := actNowOf(t, e, "a"); got == nil || *got != 4 {
		t.Fatalf("before the assessment: %v, want 4", got)
	}

	if _, err := e.s.AssessScoped(ctx, AllScope, "tester", notAffected("a", "CVE-ASSESSED")); err != nil {
		t.Fatal(err)
	}
	if got := actNowOf(t, e, "a"); got == nil || *got != 3 {
		t.Fatalf("after the assessment: %v, want 3", got)
	}
	if got := actNowOf(t, e, "b"); got == nil || *got != 0 {
		t.Fatalf("other host: %v", got)
	}
}
