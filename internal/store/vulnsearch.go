package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
	"unicode/utf8"
)

// searchCandidates is a conservative CVE prefilter, never an authorization or
// a replacement for the exact LIKE predicate. Short queries keep the LIKE path.
// The FTS phrase is bound at ?20, beyond the row filters and pagination slots.
func searchCandidates(alias, query string) string {
	if searchPhrase(query) == "" {
		return ""
	}
	return ` AND ` + alias + `.vuln_id IN (SELECT t.vuln_id FROM vuln_search JOIN vuln_search_terms t ON t.id=vuln_search.rowid WHERE vuln_search MATCH ?20)`
}

// candQuery is the search text the dictionary prefilter is built from ("" = no prefilter). The row
// condition (LIKE) always uses Query: the prefilter only narrows, so leaving it out changes no result.
// Every searchCandidates and searchArgs of one read must get the same text.
func (f FindingFilter) candQuery() string {
	if f.noPrefilter {
		return ""
	}
	return f.Query
}

// broadSearch reports whether the search text of f occurs in at least a quarter of the text classes of
// the copy of the rows. The prefilter then removes few rows, but every statement of the page pays for
// building its CVE set again. Without a copy the answer is false (the prefilter stays).
func (s *Store) broadSearch(ctx context.Context, f CombinedFilter) bool {
	if f.Query == "" {
		return false
	}
	c := s.colsFor(ctx, f)
	if c == nil {
		return false
	}
	q, ok := colsQuery(f.Query)
	if !ok {
		return false
	}
	g, i := c.match(q)
	n := 0
	for _, m := range [][]bool{g, i} {
		for _, hit := range m {
			if hit {
				n++
			}
		}
	}
	return n > 0 && n*4 >= len(g)+len(i)
}

// withoutPrefilter removes the dictionary prefilter of a search from a condition built with
// searchCandidates(alias, query). A read of one small block (a host and a class, a CVE, a
// package) is selective already: the prefilter would only build the list of every CVE the
// text matches for each read. The exact LIKE conditions stay.
func withoutPrefilter(cond, alias, query string) string {
	if c := searchCandidates(alias, query); c != "" {
		return strings.Replace(cond, c, "", 1)
	}
	return cond
}

// withoutPrefilterAny is withoutPrefilter for a whole query text, also when the prefilter is written with
// the index switch off (+alias.vuln_id). The part queries of the kept reads read the rows of a few hosts: the
// exact LIKE conditions decide there, and the dictionary list of every matching CVE need not be built.
func withoutPrefilterAny(q, alias, query string) string {
	c := searchCandidates(alias, query)
	if c == "" {
		return q
	}
	q = strings.Replace(q, c, "", 1)
	return strings.Replace(q, strings.Replace(c, " AND "+alias+".vuln_id", " AND +"+alias+".vuln_id", 1), "", 1)
}

func searchPhrase(query string) string {
	r := []rune(query)
	if len(r) > maxQueryRunes {
		query = string(r[:maxQueryRunes])
	}
	if utf8.RuneCountInString(query) < 3 || strings.ContainsRune(query, 0) {
		return ""
	}
	return `"` + strings.ReplaceAll(query, `"`, `""`) + `"`
}

// searchArgs reserves ?20 without moving the existing numbered arguments.
func searchArgs(args []any, query string) []any {
	if searchPhrase(query) == "" {
		return args
	}
	args = slices.Grow(args, max(0, 20-len(args)))
	for len(args) < 20 {
		args = append(args, nil)
	}
	args[19] = searchPhrase(query)
	return args
}

// rowArgs fills numbered slots without shifting any existing arguments.
func rowArgs(args []any, first int, values ...any) []any {
	args = slices.Clone(args)
	for len(args) < first-1+len(values) {
		args = append(args, nil)
	}
	copy(args[first-1:], values)
	return args
}

type vulnSearchTerm struct {
	V string `json:"v"`
	T string `json:"t"`
}

// collectSearchTerms shares dictionary probes across the transaction's digests.
func (b *aggBatch) collectSearchTerms(f Finding) {
	if b.searchTerms == nil {
		b.searchTerms = map[vulnSearchTerm]bool{}
	}
	for _, text := range []string{f.VulnID, f.Title, f.Pkg} {
		if text != "" {
			b.searchTerms[vulnSearchTerm{f.VulnID, text}] = true
		}
	}
}

func (b *aggBatch) flushSearchTerms(ctx context.Context) error {
	if len(b.searchTerms) == 0 {
		return nil
	}
	ts := make([]vulnSearchTerm, 0, len(b.searchTerms))
	for t := range b.searchTerms {
		ts = append(ts, t)
	}
	slices.SortFunc(ts, func(a, b vulnSearchTerm) int {
		if c := strings.Compare(a.V, b.V); c != 0 {
			return c
		}
		return strings.Compare(a.T, b.T)
	})
	data, _ := json.Marshal(ts)
	_, err := b.tx.ExecContext(ctx, `INSERT OR IGNORE INTO vuln_search_terms(vuln_id,term) SELECT json_extract(value,'$.v'),json_extract(value,'$.t') FROM json_each(?1)`, string(data))
	if err == nil {
		clear(b.searchTerms)
	}
	return err
}

// verifyVulnSearch checks both the FTS postings and coverage of the live terms.
// Old terms are allowed: candidates are checked against current scoped rows.
func verifyVulnSearch(ctx context.Context, tx *sql.Tx) (bool, error) {
	if _, err := tx.ExecContext(ctx, `INSERT INTO vuln_search(vuln_search,rank) VALUES('integrity-check',1)`); err != nil {
		return false, err
	}
	var missing bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM (
 SELECT vuln_id,vuln_id term FROM finding_groups UNION SELECT vuln_id,title FROM finding_groups
 UNION SELECT vuln_id,binaries FROM finding_groups UNION SELECT vuln_id,source_name FROM finding_groups
 UNION SELECT vuln_id,vuln_id FROM image_findings UNION SELECT vuln_id,title FROM image_findings UNION SELECT vuln_id,pkg FROM image_findings
 ) live WHERE term<>'' AND NOT EXISTS(SELECT 1 FROM vuln_search_terms t WHERE t.vuln_id=live.vuln_id AND t.term=live.term))`).Scan(&missing)
	return missing, err
}
