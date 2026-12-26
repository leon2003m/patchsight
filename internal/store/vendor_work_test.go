package store

import (
	"context"
	"testing"
)

func seedUbuntuFindings(t *testing.T, s *Store) {
	t.Helper()
	for _, q := range []string{
		`INSERT INTO hosts(name,zabbix_id,updated_at,os_id) VALUES ('d1','1','x','debian'),('u1','2','x','ubuntu'),('r1','3','x','rocky')`,
		`INSERT INTO findings(host,ecosystem,pkg,installed,path,vuln_id,severity,fixed_version,status,title,url,first_seen,last_seen)
		 VALUES ('u1','deb','a','1','','CVE-2024-1','HIGH','2','fixed','t','','a','b'),
		        ('u1','deb','b','1','','CVE-2024-2','HIGH','2','fixed','t','','a','b'),
		        ('u1','deb','c','1','','CVE-2024-3','HIGH','2','fixed','t','','a','b'),
		        ('u1','deb','d','1','','CVE-2024-4','HIGH','2','fixed','t','','a','b'),
		        ('u1','deb','e','1','','GHSA-x','HIGH','2','fixed','t','','a','b'),
		        ('r1','rpm','a','1','','CVE-2024-1','HIGH','2','fixed','t','','a','b')`,
	} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDoctorFactsVendorWork(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	f, err := s.DoctorFacts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{VendorDebian, VendorRedHat, VendorUbuntu} {
		if f.VendorWork[k] != 0 {
			t.Errorf("empty store: work %s = %d", k, f.VendorWork[k])
		}
	}
	seedUbuntuFindings(t, s)
	f, err = s.DoctorFacts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if f.VendorWork[VendorDebian] != 1 || f.VendorWork[VendorUbuntu] != 4 || f.VendorWork[VendorRedHat] != 1 {
		t.Errorf("work %v", f.VendorWork)
	}
}

// The prod state: Ubuntu hosts with findings, a vendor_cve_cache with rows, no vendor_feeds row.
func TestDoctorFactsVendorCVEStats(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	seedUbuntuFindings(t, s)
	row := VendorVerdict{Source: VendorUbuntu, Release: "noble", Pkg: "a", CVE: "CVE-2024-1", Verdict: "needed"}
	if err := s.SaveVendorCVE(ctx, VendorUbuntu, "CVE-2024-1", []VendorVerdict{row}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveVendorCVENotFound(ctx, VendorUbuntu, "CVE-2024-2"); err != nil { // HTTP 404
		t.Fatal(err)
	}
	if err := s.SaveVendorCVEFailure(ctx, VendorUbuntu, "CVE-2024-3", "download: HTTP 503"); err != nil {
		t.Fatal(err)
	}
	f, err := s.DoctorFacts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	st := f.VendorCVE[VendorUbuntu]
	if st.OK != 2 || st.NotFound != 1 || st.Known != 2 || st.Failed != 1 || st.Pending != 1 || st.NewestOK == "" || st.LastError != "download: HTTP 503" {
		t.Errorf("stats %+v", st)
	}
	// a valid answer with zero rows is no 404; an old row (not_found NULL) is unknown
	if err := s.SaveVendorCVE(ctx, VendorUbuntu, "CVE-2024-4", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE vendor_cve_cache SET not_found=NULL WHERE cve='CVE-2024-1'`); err != nil {
		t.Fatal(err)
	}
	if f, err = s.DoctorFacts(ctx); err != nil {
		t.Fatal(err)
	}
	if st = f.VendorCVE[VendorUbuntu]; st.OK != 3 || st.NotFound != 1 || st.Known != 2 {
		t.Errorf("after an empty answer and an old row: %+v", st)
	}
	// failed CVEs: one never worked, one worked long ago
	if _, err := s.db.Exec(`UPDATE vendor_cve_cache SET error='x', last_ok='2020-01-01T00:00:00Z' WHERE cve='CVE-2024-4'`); err != nil {
		t.Fatal(err)
	}
	if f, err = s.DoctorFacts(ctx); err != nil {
		t.Fatal(err)
	}
	if st = f.VendorCVE[VendorUbuntu]; st.Failed != 2 || st.FailedNeverOK != 1 || st.FailedOldestOK != "2020-01-01T00:00:00Z" {
		t.Errorf("failed CVE facts: %+v", st)
	}
	// a slow answer is counted apart and does not count as "keeps failing"
	if _, err := s.db.Exec(`UPDATE vendor_cve_cache SET error=? WHERE cve='CVE-2024-4'`, SlowAnswerPrefix+"download: no data for 1m30s"); err != nil {
		t.Fatal(err)
	}
	if f, err = s.DoctorFacts(ctx); err != nil {
		t.Fatal(err)
	}
	if st = f.VendorCVE[VendorUbuntu]; st.Failed != 2 || st.Slow != 1 || st.FailedOldestOK != "" {
		t.Errorf("slow CVE facts: %+v", st)
	}
	if len(f.VendorFeeds) != 0 {
		t.Errorf("a vendor_feeds row appeared: %v", f.VendorFeeds)
	}
}
