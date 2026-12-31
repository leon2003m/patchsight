package store

import "context"

// ProposalsOfCVEScoped is the number of proposals of hosts in sc that list the CVE
// as a target, whatever their state. A proposal page links every CVE it lists, so
// the CVE page must exist for it even when no finding is left (the fix is installed
// and rescanned) and the history has no record.
func (s *Store) ProposalsOfCVEScoped(ctx context.Context, sc Scope, vuln string) (int, error) {
	var n int
	err := s.q().QueryRowContext(ctx, `SELECT COUNT(*) FROM proposals p WHERE `+hostScopeSQL("p.host", "?2")+`
 AND EXISTS (SELECT 1 FROM json_each(p.targets) j WHERE json_extract(j.value, '$.vuln_id') = ?1)`, vuln, sc.json()).Scan(&n)
	return n, err
}
