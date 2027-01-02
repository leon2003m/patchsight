package store

import (
	"context"
	"database/sql"
)

// digest_act (migration 0140): the act-now findings of each image digest, stored.
//
// The row of a digest counts its findings with a fix that are KEV, at the EPSS floor, critical or in
// the tier "now", without the ones that a maintainer VEX statement lowered (imageActSQL). The
// assessments are not in the number: hostActNow takes them off per host. The row is rewritten with
// the row of funnel_images (refreshFunnelImage, rebuildFunnelImages), so every write that changes a
// digest, the KEV or EPSS data or the EPSS floor keeps it current. verifyDigestAct recomputes it.

// digestActSQL selects (digest, n) for the digests that match where (a condition on the alias f of
// image_findings) and have at least one act-now finding.
func digestActSQL(where string, floor float64) string {
	return `SELECT f.digest, COUNT(*) FROM image_findings f WHERE ` + where + ` AND ` + imageActSQL(floor) + ` GROUP BY f.digest`
}

// digestActCVESQL selects (digest, vuln_id) of the findings that digestActSQL counts: one row for each
// digest and CVE (digest_act_cve, migration 0155).
func digestActCVESQL(where string, floor float64) string {
	return `SELECT DISTINCT f.digest, f.vuln_id FROM image_findings f WHERE ` + where + ` AND ` + imageActSQL(floor)
}

// rebuildDigestAct rewrites every row from the findings.
func (s *Store) rebuildDigestAct(ctx context.Context, tx *sql.Tx, floor float64) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM digest_act`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO digest_act(digest,n) `+digestActSQL("1=1", floor)); err != nil { // #nosec G202 -- constant SQL fragments, floor is a float
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM digest_act_cve`); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO digest_act_cve(digest,vuln_id) `+digestActCVESQL("1=1", floor)) // #nosec G202 -- constant SQL fragments, floor is a float
	return err
}

// refreshDigestAct rewrites the row of one digest.
func (s *Store) refreshDigestAct(ctx context.Context, tx *sql.Tx, digest string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM digest_act WHERE digest=?1`, digest); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO digest_act(digest,n) `+digestActSQL("f.digest=?1", s.thirdEPSSFloor()), digest); err != nil { // #nosec G202 -- constant SQL fragments, floor is a float, values bound
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM digest_act_cve WHERE digest=?1`, digest); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO digest_act_cve(digest,vuln_id) `+digestActCVESQL("f.digest=?1", s.thirdEPSSFloor()), digest) // #nosec G202 -- constant SQL fragments, floor is a float, values bound
	return err
}

// verifyDigestAct recomputes digest_act from the findings and compares.
func (s *Store) verifyDigestAct(ctx context.Context, tx *sql.Tx, cmp func(name, cols, a, b string) error) error {
	if _, err := tx.ExecContext(ctx, `CREATE TEMP TABLE chk_digest_act AS SELECT * FROM (SELECT digest,n FROM digest_act WHERE 0) UNION ALL SELECT * FROM (`+digestActSQL("1=1", s.thirdEPSSFloor())+`)`); err != nil { // #nosec G202 -- constant SQL fragments, floor is a float
		return err
	}
	if err := cmp("digest_act", "digest,n", "digest_act", "chk_digest_act"); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DROP TABLE chk_digest_act`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `CREATE TEMP TABLE chk_digest_act_cve AS SELECT * FROM (SELECT digest,vuln_id FROM digest_act_cve WHERE 0) UNION ALL SELECT * FROM (`+digestActCVESQL("1=1", s.thirdEPSSFloor())+`)`); err != nil { // #nosec G202 -- constant SQL fragments, floor is a float
		return err
	}
	if err := cmp("digest_act_cve", "digest,vuln_id", "digest_act_cve", "chk_digest_act_cve"); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DROP TABLE chk_digest_act_cve`)
	return err
}
