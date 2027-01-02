package store

// Contextual assessment, part 2 (docs/ASSESSMENT.md): the CVE description, the
// preconditions the local AI extracted from it, and the deterministic match
// against a host's facts. Nothing here writes an assessment or a fact: the
// suggestions are display only, and only a human POST changes state.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Limits of the preconditions (the extractor enforces the same ones; the store
// checks them again before anything is cached).
const (
	// MaxDescriptionBytes bounds the stored advisory text.
	MaxDescriptionBytes   = 4096
	MaxPreconditions      = 5
	MaxPreconditionRunes  = 200
	maxExtractErrorRunes  = 200
	extractBackoffBase    = 5 * time.Minute
	extractBackoffMax     = 6 * time.Hour
	extractStatusOK       = "ok"
	extractStatusFailed   = "failed"
	maxSuggestionsPerHost = 2000
)

// Precondition is one condition under which a CVE is exploitable: a fact key,
// the plain question for an admin, and the value that rules the CVE out. The
// text is AI output: untrusted, always escaped on output, never sent to chat
// (except the fact key).
type Precondition struct {
	Fact     string `json:"fact"`
	Question string `json:"question"`
	Safe     string `json:"safe"`
}

// CleanDescription bounds an advisory text: invalid UTF-8 and control characters
// become spaces, whitespace is folded, at most MaxDescriptionBytes bytes (on a
// rune boundary).
func CleanDescription(s string) string {
	var b strings.Builder
	space := false
	for _, r := range strings.ToValidUTF8(s, " ") {
		if unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			space = b.Len() > 0
			continue
		}
		n := utf8.RuneLen(r)
		if b.Len()+n+1 > MaxDescriptionBytes {
			break
		}
		if space {
			b.WriteByte(' ')
			space = false
		}
		b.WriteRune(r)
	}
	return b.String()
}

func descHash(d string) string {
	h := sha256.Sum256([]byte(d))
	return hex.EncodeToString(h[:])
}

// saveDescriptionTx keeps the description of a CVE (bounded again here, so no
// caller can store more). An unchanged text is not rewritten.
func saveDescriptionTx(ctx context.Context, tx *sql.Tx, vuln, desc, now string) error {
	if desc == "" {
		return nil
	}
	desc = CleanDescription(desc)
	if desc == "" {
		return nil
	}
	_, err := tx.ExecContext(ctx,
		`INSERT INTO cve_descriptions(vuln_id,hash,description,updated_at) VALUES (?1,?2,?3,?4)
		 ON CONFLICT(vuln_id) DO UPDATE SET hash=excluded.hash, description=excluded.description, updated_at=excluded.updated_at
		 WHERE cve_descriptions.hash<>excluded.hash`, vuln, descHash(desc), desc, now)
	return err
}

// CVEDescription returns the stored description of a CVE ("" = none).
func (s *Store) CVEDescription(ctx context.Context, vuln string) (string, error) {
	var d string
	err := s.db.QueryRowContext(ctx, `SELECT description FROM cve_descriptions WHERE vuln_id=?`, vuln).Scan(&d)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return d, err
}

// CVEDescriptionScoped is CVEDescription for the web layer, read from the read
// pool. The advisory text is public data keyed by the id, not tenant data: the
// scope does not narrow it (the caller has already shown a finding in scope), it
// only keeps every web read on the scoped API.
func (s *Store) CVEDescriptionScoped(ctx context.Context, _ Scope, vuln string) (string, error) {
	var d string
	err := s.q().QueryRowContext(ctx, `SELECT description FROM cve_descriptions WHERE vuln_id=?`, vuln).Scan(&d)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return d, err
}

// ExtractionJob is a CVE that needs its preconditions extracted.
type ExtractionJob struct {
	VulnID      string
	Title       string
	Description string
	Hash        string // of Description; hand it back to SaveExtraction*
}

// ExtractMaxFails is the number of consecutive failures for one description hash
// after which a CVE is no longer retried (the row stays 'failed'); a changed
// description starts over.
const ExtractMaxFails = 5

var needsExtractionSQL = fmt.Sprintf(`(p.vuln_id IS NULL OR p.desc_hash<>d.hash OR (p.status='failed' AND p.fails<%d AND p.next_try<=?1))`, ExtractMaxFails)

// ExtractionCandidates returns up to limit CVEs that are current findings of a
// host, have a description and no valid cached result: none yet, one made for
// another description, or a failed one whose backoff has passed (and that has
// failed fewer than ExtractMaxFails times). Highest
// severity first, then the newest finding.
func (s *Store) ExtractionCandidates(ctx context.Context, limit int) ([]ExtractionJob, error) {
	return queryAll(ctx, s.q(), `SELECT d.vuln_id, MAX(g.title), d.description, d.hash,
   MIN(CASE g.severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END) AS sr, MAX(g.first_seen) AS fs
 `+extractionFromSQL+` GROUP BY d.vuln_id ORDER BY sr, fs DESC, d.vuln_id LIMIT ?2`,
		func(r *sql.Rows, j *ExtractionJob) error {
			var sr int
			var fs string
			return r.Scan(&j.VulnID, &j.Title, &j.Description, &j.Hash, &sr, &fs)
		}, s.nowStr(), limit)
}

// extractionFromSQL drives the candidates from the descriptions that have no
// valid cached result, probing finding_groups_vulnid (the groups of the CVE) for
// a current host finding: a pass over the cached CVEs costs one primary-key probe
// each instead of a scan of all findings.
var extractionFromSQL = `FROM cve_descriptions d LEFT JOIN cve_preconditions p ON p.vuln_id=d.vuln_id
 CROSS JOIN finding_groups g INDEXED BY finding_groups_vulnid ON g.vuln_id=d.vuln_id
 WHERE g.host IN (SELECT name FROM hosts) AND ` + needsExtractionSQL

// validPreconditions checks what the extractor already checked.
func validPreconditions(ps []Precondition) bool {
	if len(ps) > MaxPreconditions {
		return false
	}
	for _, p := range ps {
		if !factKeyRe.MatchString(p.Fact) {
			return false
		}
		for _, t := range []string{p.Question, p.Safe} {
			if c, ok := cleanLine(t); !ok || c == "" || c != t || utf8.RuneCountInString(t) > MaxPreconditionRunes {
				return false
			}
		}
	}
	return true
}

// SaveExtraction caches the result for the description with the given hash. It
// is dropped silently if the description changed meanwhile (the next pass asks
// again), and refused if it is not valid.
func (s *Store) SaveExtraction(ctx context.Context, vuln, hash string, ps []Precondition) error {
	if !validPreconditions(ps) {
		return invalid("preconditions are not valid")
	}
	if ps == nil {
		ps = []Precondition{}
	}
	b, err := json.Marshal(ps)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO cve_preconditions(vuln_id,desc_hash,status,preconditions,fails,next_try,last_error,updated_at)
		 SELECT ?1,?2,'ok',?3,0,'','',?4 WHERE EXISTS (SELECT 1 FROM cve_descriptions WHERE vuln_id=?1 AND hash=?2)
		 ON CONFLICT(vuln_id) DO UPDATE SET desc_hash=excluded.desc_hash, status='ok', preconditions=excluded.preconditions,
		   fails=0, next_try='', last_error='', updated_at=excluded.updated_at`, vuln, hash, string(b), s.nowStr())
	return err
}

// SaveExtractionFailure caches a failed attempt with a backoff (5 minutes, then
// doubling, at most 6 hours). msg is a short fixed-style error text; it is
// folded to one line and cut, and must never contain CVE text.
func (s *Store) SaveExtractionFailure(ctx context.Context, vuln, hash, msg string) error {
	msg = strings.Join(strings.Fields(strings.ToValidUTF8(msg, "")), " ")
	if r := []rune(msg); len(r) > maxExtractErrorRunes {
		msg = string(r[:maxExtractErrorRunes])
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	fails := 1
	var oldHash, status string
	var oldFails int
	err = tx.QueryRowContext(ctx, `SELECT desc_hash,status,fails FROM cve_preconditions WHERE vuln_id=?`, vuln).Scan(&oldHash, &status, &oldFails)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil && oldHash == hash && status == extractStatusFailed {
		fails = oldFails + 1
	}
	d := min(extractBackoffBase<<min(fails-1, 10), extractBackoffMax)
	_, err = tx.ExecContext(ctx,
		`INSERT INTO cve_preconditions(vuln_id,desc_hash,status,preconditions,fails,next_try,last_error,updated_at)
		 SELECT ?1,?2,'failed','[]',?3,?4,?5,?6 WHERE EXISTS (SELECT 1 FROM cve_descriptions WHERE vuln_id=?1 AND hash=?2)
		 ON CONFLICT(vuln_id) DO UPDATE SET desc_hash=excluded.desc_hash, status='failed', preconditions='[]', fails=excluded.fails,
		   next_try=excluded.next_try, last_error=excluded.last_error, updated_at=excluded.updated_at`,
		vuln, hash, fails, s.now().UTC().Add(d).Format(expiryLayout), msg, s.nowStr())
	if err != nil {
		return err
	}
	return tx.Commit()
}

// ExtractionStats are the counters of the extraction cache (diagnostics; no CVE
// text). Pending counts the CVEs ExtractionCandidates would return right now.
type ExtractionStats struct {
	Cached, Failed, Pending int
	LastError, LastErrorAt  string
	LastOKAt                string // newest successful extraction, "" = none
	// OfflineAt is the newest pass that found the AI backend offline, OfflineSince the first one of
	// that outage ("" = never).
	OfflineAt, OfflineSince string
}

// Keys of the offline state in digest_state, the store's small key/value table.
const (
	llmOfflineAtKey    = "llm_offline_at"
	llmOfflineSinceKey = "llm_offline_since"
)

// SaveLLMOffline records that the AI backend is offline now. The start of the outage is kept until a
// result (success or failure) is cached after the newest offline record.
func (s *Store) SaveLLMOffline(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	now := s.nowStr()
	if _, err := tx.ExecContext(ctx, `INSERT INTO digest_state(k,v) VALUES (?1,?2) ON CONFLICT(k) DO UPDATE SET v=excluded.v
	 WHERE EXISTS (SELECT 1 FROM cve_preconditions WHERE updated_at >= (SELECT v FROM digest_state WHERE k=?3))`,
		llmOfflineSinceKey, now, llmOfflineAtKey); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO digest_state(k,v) VALUES (?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, llmOfflineAtKey, now); err != nil {
		return err
	}
	return tx.Commit()
}

// ExtractionStats reads the counters.
func (s *Store) ExtractionStats(ctx context.Context) (ExtractionStats, error) {
	var st ExtractionStats
	err := s.db.QueryRowContext(ctx,
		`SELECT COALESCE(SUM(status='ok'),0), COALESCE(SUM(status='failed'),0) FROM cve_preconditions`).Scan(&st.Cached, &st.Failed)
	if err != nil {
		return st, err
	}
	err = s.db.QueryRowContext(ctx,
		`SELECT COUNT(DISTINCT d.vuln_id) `+extractionFromSQL, s.nowStr()).Scan(&st.Pending)
	if err != nil {
		return st, err
	}
	return st, lastExtraction(ctx, s.db, &st)
}

// lastExtraction fills the newest failure and success of the extraction cache and the offline state.
func lastExtraction(ctx context.Context, q querier, st *ExtractionStats) error {
	err := q.QueryRowContext(ctx, `SELECT last_error, updated_at FROM cve_preconditions WHERE status='failed' AND last_error<>'' ORDER BY updated_at DESC LIMIT 1`).
		Scan(&st.LastError, &st.LastErrorAt)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	return q.QueryRowContext(ctx, `SELECT COALESCE(MAX(updated_at), ''),
	 COALESCE((SELECT v FROM digest_state WHERE k=?1), ''), COALESCE((SELECT v FROM digest_state WHERE k=?2), '')
	 FROM cve_preconditions WHERE status='ok'`, llmOfflineAtKey, llmOfflineSinceKey).Scan(&st.LastOKAt, &st.OfflineAt, &st.OfflineSince)
}

// Matched is a precondition that the host's facts satisfy, with the fact's value.
type Matched struct {
	Precondition
	Value string
}

// Match is the result of checking preconditions against a host's facts.
type Match struct {
	Satisfied  []Matched
	Missing    []Precondition // no current fact with that key
	Mismatched []Precondition // a current fact with another value
}

// Probable reports "probably not affected": at least one precondition, and all
// of them satisfied.
func (m Match) Probable() bool {
	return len(m.Satisfied) > 0 && len(m.Missing) == 0 && len(m.Mismatched) == 0
}

// MatchPreconditions is the deterministic matching, plain Go and no AI: a
// precondition is satisfied only if the host has a current fact (it has no
// expiry, or its expiry is after now, both in the layout of Store.nowStr) with that key whose value
// equals the safe value, trimmed and case-insensitive.
func MatchPreconditions(ps []Precondition, facts []Fact, now string) Match {
	byKey := map[string]Fact{}
	for _, f := range facts {
		if f.Current(now) {
			byKey[f.Key] = f
		}
	}
	var m Match
	for _, p := range ps {
		f, ok := byKey[p.Fact]
		switch {
		case !ok:
			m.Missing = append(m.Missing, p)
		case strings.EqualFold(strings.TrimSpace(f.Value), strings.TrimSpace(p.Safe)):
			m.Satisfied = append(m.Satisfied, Matched{p, f.Value})
		default:
			m.Mismatched = append(m.Mismatched, p)
		}
	}
	return m
}

// Suggestion is the AI-derived hint for one CVE on one host. It is display only.
type Suggestion struct {
	VulnID string
	// Probable: all preconditions are satisfied by the host's facts (see
	// Match.Probable). Matched are the satisfied ones.
	Probable bool
	Matched  []Matched
	// Questions are the preconditions without a fact (only when no
	// precondition is contradicted by a fact: otherwise the CVE is not
	// suggested away and asking would be noise).
	Questions []Precondition
	// Context: the finding already has a current human assessment. The hint is
	// shown as context only, never as a suggestion.
	Context bool
	// Severity is the worst severity of the CVE's findings on the host
	// (CRITICAL, HIGH, MEDIUM, LOW or UNKNOWN); Pkg is the package of that
	// finding. They only order and label the list.
	Severity, Pkg string
}

// SeverityRank orders severities worst first; anything unrated ranks last.
func SeverityRank(s string) int { return rankOf(severityRank, s) }

// SuggestionsScoped returns the hints for the host's current findings, by CVE
// id. A host outside sc has none (nil). Only a result cached for the CVE's
// current description counts. A human assessment that has not expired (any
// state) makes the hint context-only.
func (s *Store) SuggestionsScoped(ctx context.Context, sc Scope, host string) (map[string]*Suggestion, error) {
	ok, err := s.hostVisible(ctx, sc, host)
	if err != nil || !ok {
		return nil, err
	}
	type row struct{ id, raw string }
	rows, err := queryAll(ctx, s.db, `SELECT p.vuln_id, p.preconditions FROM cve_preconditions p
 JOIN cve_descriptions d ON d.vuln_id=p.vuln_id AND d.hash=p.desc_hash
 WHERE p.status='ok' AND p.preconditions<>'[]' AND p.vuln_id IN (SELECT vuln_id FROM findings WHERE host=?1)
 ORDER BY p.vuln_id LIMIT ?2`,
		func(r *sql.Rows, v *row) error { return r.Scan(&v.id, &v.raw) }, host, maxSuggestionsPerHost)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	facts, err := s.HostFactsScoped(ctx, sc, host)
	if err != nil {
		return nil, err
	}
	now := s.nowStr()
	cur, err := queryAll(ctx, s.db, `SELECT `+assessCols+` FROM assessments a WHERE host=?1 AND image='' AND id=(SELECT MAX(x.id) FROM assessments x WHERE x.host=a.host AND x.image=a.image AND x.vuln_id=a.vuln_id)`,
		func(r *sql.Rows, a *Assessment) error { return scanAssessment(r, a, now) }, host)
	if err != nil {
		return nil, err
	}
	human := map[string]bool{}
	for _, a := range cur {
		if a.Source == SourceHuman && !a.Expired {
			human[a.VulnID] = true
		}
	}
	ids := make([]any, 0, len(rows))
	for _, r := range rows {
		ids = append(ids, r.id)
	}
	pk, err := s.cvePackageNames(ctx, host, ids)
	if err != nil {
		return nil, err
	}
	strong, err := s.exploitedCVEs(ctx, ids)
	if err != nil {
		return nil, err
	}
	sevs, err := s.cveWorstFindings(ctx, host, ids)
	if err != nil {
		return nil, err
	}
	out := map[string]*Suggestion{}
	for _, r := range rows {
		var ps []Precondition
		if json.Unmarshal([]byte(r.raw), &ps) != nil || !validPreconditions(ps) || len(ps) == 0 {
			continue
		}
		m := MatchPreconditions(ps, facts, now)
		sg := &Suggestion{VulnID: r.id, Context: human[r.id], Severity: "UNKNOWN"}
		if w, ok := sevs[r.id]; ok {
			sg.Severity, sg.Pkg = w.sev, w.pkg
		}
		switch {
		case m.Probable():
			if strong[r.id] || !factsMatchPackages(m.Satisfied, pk[r.id]) {
				// The AI text may be steered by the advisory text: a fact that is
				// not about a package of this CVE on the host, or a CVE that is
				// exploited, is never "probably not affected". The questions
				// stay visible (answering only records a fact).
				for _, x := range m.Satisfied {
					sg.Questions = append(sg.Questions, x.Precondition)
				}
			} else {
				sg.Probable, sg.Matched = true, m.Satisfied
			}
		case len(m.Mismatched) == 0 && len(m.Missing) > 0:
			sg.Questions, sg.Matched = m.Missing, m.Satisfied
		default:
			continue
		}
		out[r.id] = sg
	}
	return out, nil
}

// RelyKeys are the fact keys of the matched preconditions, sorted, without
// duplicates: what the confirm form relies on.
func RelyKeys(m []Matched) []string {
	var ks []string
	for _, x := range m {
		ks = append(ks, x.Fact)
	}
	slices.Sort(ks)
	return slices.Compact(ks)
}

// SuggestionNote is the pre-filled note of the confirm form: the facts the
// suggestion rests on (the admin's own fact keys and values), no AI text.
func SuggestionNote(m []Matched) string {
	parts := make([]string, 0, len(m))
	for _, x := range m {
		parts = append(parts, x.Fact+"="+x.Value)
	}
	slices.Sort(parts)
	n := "Confirmed from the AI suggestion: every precondition is ruled out by the host's facts (" + strings.Join(parts, ", ") + ")."
	if r := []rune(n); len(r) > MaxNoteRunes {
		n = string(r[:MaxNoteRunes-3]) + "..."
	}
	return n
}

// cvePackageNames returns, per CVE id, the lower-cased package and source names
// of the host's findings of that CVE.
func (s *Store) cvePackageNames(ctx context.Context, host string, ids []any) (map[string][]string, error) {
	out := map[string][]string{}
	if len(ids) == 0 {
		return out, nil
	}
	type row struct{ id, pkg, src string }
	rows, err := queryAll(ctx, s.db, `SELECT vuln_id,pkg,source_name FROM findings WHERE host=? AND vuln_id IN (`+placeholders(len(ids))+`)`,
		func(r *sql.Rows, v *row) error { return r.Scan(&v.id, &v.pkg, &v.src) }, append([]any{host}, ids...)...)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		out[r.id] = append(out[r.id], strings.ToLower(r.pkg), strings.ToLower(r.src))
	}
	return out, nil
}

type worstFinding struct{ sev, pkg string }

// cveWorstFindings is the worst severity (and its package) per CVE among the
// host's findings.
func (s *Store) cveWorstFindings(ctx context.Context, host string, ids []any) (map[string]worstFinding, error) {
	out := map[string]worstFinding{}
	if len(ids) == 0 {
		return out, nil
	}
	type row struct{ id, sev, pkg string }
	rows, err := queryAll(ctx, s.db, `SELECT vuln_id,severity,pkg FROM findings WHERE host=? AND vuln_id IN (`+placeholders(len(ids))+`) ORDER BY pkg`,
		func(r *sql.Rows, v *row) error { return r.Scan(&v.id, &v.sev, &v.pkg) }, append([]any{host}, ids...)...)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		if r.sev == "" {
			r.sev = "UNKNOWN"
		}
		if w, ok := out[r.id]; !ok || SeverityRank(r.sev) < SeverityRank(w.sev) {
			out[r.id] = worstFinding{r.sev, r.pkg}
		}
	}
	return out, nil
}

// exploitedCVEs are the ids on CISA KEV or with an EPSS score at or above the
// VEX override floor: for them no "probably not affected" hint is made.
func (s *Store) exploitedCVEs(ctx context.Context, ids []any) (map[string]bool, error) {
	out := map[string]bool{}
	if len(ids) == 0 {
		return out, nil
	}
	floor := s.vexEPSS
	if floor <= 0 || floor > 1 {
		floor = DefaultVexEPSSFloor
	}
	ph := placeholders(len(ids))
	args := append(append(slices.Clone(ids), floor), ids...)
	got, err := queryAll(ctx, s.db, `SELECT cve FROM epss WHERE cve IN (`+ph+`) AND score>=? UNION SELECT cve FROM kev WHERE cve IN (`+ph+`)`,
		func(r *sql.Rows, v *string) error { return r.Scan(v) }, args...)
	if err != nil {
		return nil, err
	}
	for _, c := range got {
		out[c] = true
	}
	return out, nil
}

func placeholders(n int) string {
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}

// factsMatchPackages reports whether the product part of every fact key (before
// the first ".") names one of the packages or source packages. Case-insensitive;
// a lib prefix and a -dev, -common, -bin, -data suffix are ignored.
func factsMatchPackages(ms []Matched, names []string) bool {
	if len(ms) == 0 {
		return false
	}
	norm := map[string]bool{}
	for _, n := range names {
		if n != "" {
			norm[normPkg(n)] = true
		}
	}
	for _, m := range ms {
		prod, _, _ := strings.Cut(m.Fact, ".")
		prod = normPkg(strings.ToLower(prod))
		if !norm[prod] && !(prod == "ssh" && hasSSHPackage(norm)) {
			return false
		}
	}
	return true
}

// hasSSHPackage: an ssh.* fact (ssh.present, ssh.password_login) is about the
// SSH server, which Debian ships as openssh-server (and dropbear on small hosts).
func hasSSHPackage(norm map[string]bool) bool {
	for n := range norm {
		if strings.HasPrefix(n, "openssh") || n == "ssh" || n == "dropbear" || strings.HasPrefix(n, "dropbear-") {
			return true
		}
	}
	return false
}

func normPkg(n string) string {
	n = strings.TrimPrefix(n, "lib")
	for _, suf := range []string{"-dev", "-common", "-bin", "-data"} {
		n = strings.TrimSuffix(n, suf)
	}
	return n
}
