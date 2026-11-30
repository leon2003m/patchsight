package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
)

// OpenGroupsByPackageScoped counts, for the package names in names, the open finding groups
// of the hosts in sc whose representative package is that name and that match the search text
// query (the same match as the search of /vulns). Assessed (not affected) groups and the kernel
// groups of system containers are not open. It reads the stored groups through the index on the
// package name: the hint on the packages page needs it for the packages of one page only.
func (s *Store) OpenGroupsByPackageScoped(ctx context.Context, sc Scope, query string, names []string) (map[string]int, error) {
	out := map[string]int{}
	if len(names) == 0 || sc.Empty() {
		return out, nil
	}
	f := CombinedFilter{FindingFilter: FindingFilter{Query: query, scope: sc}}
	if c := s.colsFor(ctx, f); c != nil {
		// an error of the copy is no error of the request: the tables answer
		if m, err := s.openGroupsByPackageCols(ctx, c, f, names); err == nil {
			return m, nil
		}
	}
	where, args := f.groupWhere()
	nj, _ := json.Marshal(names)
	a := rowArgs(args, 11, string(nj), nil, s.nowStr())
	rs, err := queryAll(ctx, s.q(), `SELECT g.pkg, COUNT(*) FROM finding_groups g`+where+` AND g.pkg IN (SELECT value FROM json_each(?11))
 AND NOT EXISTS (SELECT 1 FROM (`+strings.ReplaceAll(currentNotAffected1, "?1", "?13")+`) WHERE na_host=g.host AND na_vuln=g.vuln_id) GROUP BY g.pkg`,
		func(r *sql.Rows, x *[2]any) error {
			var p string
			var n int
			if err := r.Scan(&p, &n); err != nil {
				return err
			}
			x[0], x[1] = p, n
			return nil
		}, a...)
	if err != nil {
		return nil, err
	}
	for _, r := range rs {
		out[r[0].(string)] = r[1].(int)
	}
	return out, nil
}
