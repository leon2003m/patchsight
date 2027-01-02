package store

import (
	"context"
	"testing"
	"time"
)

// The start of an outage is kept over the offline records, and starts again after a cached result.
func TestExtractionOfflineState(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	offline := func() ExtractionStats {
		t.Helper()
		if err := s.SaveLLMOffline(ctx); err != nil {
			t.Fatal(err)
		}
		st, err := s.ExtractionStats(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	first := offline().OfflineSince
	now = now.Add(time.Hour)
	if st := offline(); st.OfflineSince != first || st.OfflineAt == first {
		t.Errorf("same outage: %+v", st)
	}
	now = now.Add(time.Hour)
	if _, err := s.db.Exec(`INSERT INTO cve_preconditions(vuln_id,desc_hash,status,preconditions,fails,next_try,last_error,updated_at)
	 VALUES ('CVE-1','h','ok','[]',0,'','',?)`, s.nowStr()); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)
	if st := offline(); st.OfflineSince != st.OfflineAt {
		t.Errorf("new outage: %+v", st)
	}
}

// Migration 0196 sets the rows that an offline backend made "failed" back to pending, and only these.
func TestExtractionOfflineRetryMigration(t *testing.T) {
	t.Parallel()
	s := open(t)
	for id, msg := range map[string]string{
		"CVE-404":  "llm: unexpected status 404",
		"CVE-DIAL": `llm: request: Post "http://ai/v1/chat/completions": dial tcp 10.0.0.1:80: connect: connection refused`,
		"CVE-500":  "llm: unexpected status 500",
	} {
		if _, err := s.db.Exec(`INSERT INTO cve_preconditions(vuln_id,desc_hash,status,preconditions,fails,next_try,last_error,updated_at)
		 VALUES (?,'h','failed','[]',5,'',?,'')`, id, msg); err != nil {
			t.Fatal(err)
		}
	}
	b, err := migrationsFS.ReadFile("migrations/0196_llm_offline_retry.sql")
	if err != nil {
		t.Fatal(err)
	}
	for range 2 { // idempotent
		if _, err := s.db.Exec(string(b)); err != nil {
			t.Fatal(err)
		}
	}
	var left string
	if err := s.db.QueryRow(`SELECT group_concat(vuln_id) FROM cve_preconditions`).Scan(&left); err != nil || left != "CVE-500" {
		t.Errorf("left %q %v", left, err)
	}
}
