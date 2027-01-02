package store

// Contextual assessment, part 1 (docs/ASSESSMENT.md): an admin records whether
// a CVE really affects a host (VEX-like states), with facts that expire. Only a
// current not_affected lowers a finding, and only a human can set it. History
// is append-only: the current assessment of (host, CVE) is its newest row.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Assessment states. "Fixed" is not one: it comes from scans.
const (
	AssessAffected      = "affected"
	AssessNotAffected   = "not_affected"
	AssessInvestigating = "under_investigation"
)

// AssessStates lists the states a human may choose.
var AssessStates = []string{AssessAffected, AssessNotAffected, AssessInvestigating}

// Justifications are the CISA VEX justifications; not_affected needs one.
var Justifications = []string{
	"component_not_present",
	"vulnerable_code_not_present",
	"vulnerable_code_not_in_execute_path",
	"vulnerable_code_cannot_be_controlled_by_adversary",
	"inline_mitigations_already_exist",
}

// Sources of an assessment or a fact. Part 2 (the local AI) adds its own value
// for suggestions; it never writes an assessment by itself.
const (
	SourceHuman  = "human"
	SourceSystem = "system"
	// SystemActor is the actor of rows the system writes (reopen, expiry).
	SystemActor = "system"
)

// Limits of the input.
const (
	MaxNoteRunes          = 500
	MaxFactValueRunes     = 200
	MaxFactsPerHost       = 50
	MaxFactsPerAssessment = 10
	maxVulnIDRunes        = 100 // the finding search caps its query at this length
	// DefaultAssessExpiry is used when the store was not told otherwise
	// ([assessment] default_expiry); MaxAssessExpiry is the hard maximum.
	DefaultAssessExpiry = 90 * 24 * time.Hour
	MaxAssessExpiry     = 365 * 24 * time.Hour
	// expiryLayout: fixed width, so expiry times compare as strings.
	expiryLayout = "2006-01-02T15:04:05Z"
	// eventKeep is how long assessment events stay in the table.
	eventKeep = 90 * 24 * time.Hour
)

var factKeyRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)

// Errors of the assessment writes. ErrInvalid wraps a fixed message that is safe
// to show to the user.
var (
	ErrInvalid         = errors.New("invalid input")
	ErrFindingNotFound = errors.New("no such finding on this host")
	ErrFactNotFound    = errors.New("no such fact")
)

func invalid(msg string) error { return fmt.Errorf("%w: %s", ErrInvalid, msg) }

// Assessment is one row of the history.
type Assessment struct {
	ID           int64
	Host, VulnID string
	// Image is the image repository the assessment is about ("" = the host's
	// package findings), see ImageRepoOfScanRef.
	Image         string
	State         string
	Justification string
	Note          string
	Actor         string
	CreatedAt     string
	ExpiresAt     string // not_affected only, "" otherwise
	Facts         []string
	Source        string
	Reason        string // why a system row was written, "" for a human row

	// Derived when read (never stored). Expired: an expiry that has passed.
	// Active: a not_affected that has not expired, the only state that lowers a
	// finding.
	Expired, Active bool
}

// Fact is a short statement about a host.
type Fact struct {
	Host, Key, Value string
	Source           string
	ConfirmedBy      string
	ConfirmedAt      string
	ExpiresAt        string // "" = never expires (valid until revoked)
}

// Current reports whether the fact counts at now (Store.nowStr layout): it has
// no expiry, or its expiry is after now.
func (f Fact) Current(now string) bool { return f.ExpiresAt == "" || f.ExpiresAt > now }

// FactInput is a fact recorded together with an assessment.
type FactInput struct{ Key, Value string }

// AssessInput is one assessment to save.
type AssessInput struct {
	Host, VulnID string
	// Image: "" = the host's package findings, else an image repository as
	// ImageRepoOfScanRef returns it (validated by normalizeAssess).
	Image         string
	State         string
	Justification string
	Note          string
	// ExpiryDays: 0 = the configured default, else 1..365. It is the expiry of a
	// not_affected assessment and of the facts recorded with it.
	ExpiryDays int
	// ReliesOn are keys of existing facts of the host; NewFacts are recorded
	// (or changed) first and relied on as well.
	ReliesOn []string
	NewFacts []FactInput
}

// SetAssessmentDefaultExpiry sets the expiry used when the user gives none
// (config [assessment] default_expiry). Values outside 1 day..MaxAssessExpiry
// are ignored. Call it once at startup.
func (s *Store) SetAssessmentDefaultExpiry(d time.Duration) {
	if d >= 24*time.Hour && d <= MaxAssessExpiry {
		s.assessExpiry = d
		if s.reader != nil {
			s.reader.assessExpiry = d
		}
	}
}

// AssessmentDefaultExpiry is the expiry used when the user gives none.
func (s *Store) AssessmentDefaultExpiry() time.Duration {
	if s.assessExpiry > 0 {
		return s.assessExpiry
	}
	return DefaultAssessExpiry
}

func (s *Store) nowStr() string { return s.now().UTC().Format(expiryLayout) }

// expiryFor is now plus days (0 = default), as a stored expiry time.
func (s *Store) expiryFor(days int) (string, error) {
	d := s.AssessmentDefaultExpiry()
	if days != 0 {
		// Compare in days before multiplying: a huge value would overflow the duration.
		if days < 1 || days > int(MaxAssessExpiry/(24*time.Hour)) {
			return "", invalid("expiry must be between 1 and 365 days")
		}
		d = time.Duration(days) * 24 * time.Hour
	}
	return s.now().UTC().Add(d).Format(expiryLayout), nil
}

// activeNotAffected1 is "a current, unexpired not_affected assessment exists for
// this finding row", for a query on the findings table, with nowStr() as ?1.
const activeNotAffected1 = `EXISTS (SELECT 1 FROM assessments a WHERE a.host=findings.host AND a.image='' AND a.vuln_id=findings.vuln_id AND a.state='not_affected' AND a.expires_at>?1
 AND a.id=(SELECT MAX(x.id) FROM assessments x WHERE x.host=a.host AND x.image=a.image AND x.vuln_id=a.vuln_id))`

// currentNotAffected1 lists (na_host, na_vuln) of every host finding that has a
// current, unexpired not_affected assessment (same rule as activeNotAffected1),
// with nowStr() as ?1. It is small, so queries can start from it.
const currentNotAffected1 = `SELECT a.host AS na_host, a.vuln_id AS na_vuln FROM assessments a WHERE a.image='' AND a.state='not_affected' AND a.expires_at>?1
 AND a.id=(SELECT MAX(x.id) FROM assessments x WHERE x.host=a.host AND x.image=a.image AND x.vuln_id=a.vuln_id)`

// currentImageNotAffected1 is the same for image findings: (ni_host, ni_image, ni_vuln).
const currentImageNotAffected1 = `SELECT a.host AS ni_host, a.image AS ni_image, a.vuln_id AS ni_vuln FROM assessments a WHERE a.image<>'' AND a.state='not_affected' AND a.expires_at>?1
 AND a.id=(SELECT MAX(x.id) FROM assessments x WHERE x.host=a.host AND x.image=a.image AND x.vuln_id=a.vuln_id)`

// activeNotAffectedSQL is activeNotAffected1 with now bound as the numbered
// parameter now (for example "?3").
func activeNotAffectedSQL(now string) string {
	return strings.ReplaceAll(activeNotAffected1, "?1", now)
}

const assessCols = `id,host,vuln_id,state,justification,note,actor,created_at,expires_at,facts,source,reason,image`

func scanAssessment(r interface{ Scan(...any) error }, a *Assessment, now string) error {
	var facts string
	if err := r.Scan(&a.ID, &a.Host, &a.VulnID, &a.State, &a.Justification, &a.Note, &a.Actor, &a.CreatedAt, &a.ExpiresAt, &facts, &a.Source, &a.Reason, &a.Image); err != nil {
		return err
	}
	if err := json.Unmarshal([]byte(facts), &a.Facts); err != nil {
		a.Facts = nil // unreadable: relies on nothing known
	}
	a.Expired = a.ExpiresAt != "" && a.ExpiresAt <= now
	a.Active = a.State == AssessNotAffected && !a.Expired
	return nil
}

// cleanLine folds all whitespace (including newlines) to single spaces and
// rejects anything that is not valid, printable text.
func cleanLine(s string) (string, bool) {
	s = strings.Join(strings.Fields(s), " ")
	if !utf8.ValidString(s) {
		return "", false
	}
	for _, r := range s {
		if unicode.IsControl(r) || !unicode.IsPrint(r) {
			return "", false
		}
	}
	return s, true
}

// normalize validates in and returns the cleaned copy.
func normalizeAssess(in AssessInput) (AssessInput, error) {
	var ok bool
	if in.Host == "" || len(in.Host) > 255 {
		return in, invalid("host is required")
	}
	if in.VulnID, ok = cleanLine(in.VulnID); !ok || in.VulnID == "" || utf8.RuneCountInString(in.VulnID) > maxVulnIDRunes {
		return in, invalid("vulnerability id is missing or invalid")
	}
	if in.Image != "" && !validImageRepo(in.Image) {
		return in, invalid("invalid image repository")
	}
	if !slices.Contains(AssessStates, in.State) {
		return in, invalid("unknown state")
	}
	if in.Note, ok = cleanLine(in.Note); !ok {
		return in, invalid("the note contains characters that are not allowed")
	}
	if utf8.RuneCountInString(in.Note) > MaxNoteRunes {
		return in, invalid("the note is longer than 500 characters")
	}
	if in.State == AssessNotAffected {
		if !slices.Contains(Justifications, in.Justification) {
			return in, invalid("not_affected needs one of the listed justifications")
		}
		if in.Note == "" {
			return in, invalid("not_affected needs a note that says why")
		}
	} else if in.Justification != "" {
		return in, invalid("a justification is only valid for not_affected")
	}
	keys := map[string]bool{}
	for _, k := range in.ReliesOn {
		if !factKeyRe.MatchString(k) {
			return in, invalid("invalid fact key")
		}
		keys[k] = true
	}
	facts := make([]FactInput, 0, len(in.NewFacts))
	for _, f := range in.NewFacts {
		if !factKeyRe.MatchString(f.Key) {
			return in, invalid("invalid fact key")
		}
		v, err := normalizeFactValue(f.Value)
		if err != nil {
			return in, err
		}
		keys[f.Key] = true
		facts = append(facts, FactInput{f.Key, v})
	}
	if len(keys) > MaxFactsPerAssessment {
		return in, invalid("too many facts for one assessment")
	}
	in.NewFacts = facts
	return in, nil
}

func normalizeFactValue(v string) (string, error) {
	v, ok := cleanLine(v)
	if !ok {
		return "", invalid("the fact value contains characters that are not allowed")
	}
	if v == "" || utf8.RuneCountInString(v) > MaxFactValueRunes {
		return "", invalid("a fact value must be 1 to 200 characters")
	}
	return v, nil
}

// AssessScoped saves an assessment of (host, image, CVE) as the current one;
// image "" is the host's package findings, else an image repository (see
// ImageRepoOfScanRef). sc is the scope in which the actor may act
// (Scope.AdminStore of the web layer): the host
// is checked against it inside the transaction, so a host a refresh just moved
// to another tenant is refused (ErrHostNotVisible), as approvals are. The CVE
// must be a current finding of the host (ErrFindingNotFound), for an image: of a
// digest that a container of the host with that repository runs. Facts are
// recorded first; a fact whose value changes reopens the other assessments that
// rely on it. The audit entry carries the host's tenant tag, and a chat event is
// queued in the same transaction.
func (s *Store) AssessScoped(ctx context.Context, sc Scope, actor string, in AssessInput) (Assessment, error) {
	in, err := normalizeAssess(in)
	if err != nil {
		return Assessment{}, err
	}
	if actor == "" {
		return Assessment{}, invalid("no actor")
	}
	expires, err := s.expiryFor(in.ExpiryDays)
	if err != nil {
		return Assessment{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Assessment{}, err
	}
	defer func() { _ = tx.Rollback() }()
	a, err := s.assessTx(ctx, tx, sc, actor, in, expires, "", assessSkip{{in.Image, in.VulnID}: true})
	if err != nil {
		return Assessment{}, err
	}
	if err := s.refreshRollups(ctx, tx, []string{in.Host}, rollupAssess); err != nil {
		return Assessment{}, err
	}
	if err := tx.Commit(); err != nil {
		return Assessment{}, err
	}
	return a, nil
}

// assessTx is the write of one assessment inside tx: in is normalized, expires
// is the stored expiry time, batch is "" for a single save.
func (s *Store) assessTx(ctx context.Context, tx *sql.Tx, sc Scope, actor string, in AssessInput, expires, batch string, skip assessSkip) (Assessment, error) {
	if err := hostInScopeTx(ctx, tx, sc, in.Host); err != nil {
		return Assessment{}, err
	}
	present, err := findingPresentTx(ctx, tx, in.Host, in.Image, in.VulnID)
	if err != nil {
		return Assessment{}, err
	}
	if !present {
		return Assessment{}, ErrFindingNotFound
	}
	keys := map[string]bool{}
	for _, f := range in.NewFacts {
		if _, err := s.setFactTx(ctx, tx, actor, in.Host, f.Key, f.Value, expires, skip, batch); err != nil {
			return Assessment{}, err
		}
		keys[f.Key] = true
	}
	now := s.nowStr()
	for _, k := range in.ReliesOn {
		var exp string
		err := tx.QueryRowContext(ctx, `SELECT expires_at FROM host_facts WHERE host=?1 AND key=?2`, in.Host, k).Scan(&exp)
		if errors.Is(err, sql.ErrNoRows) {
			return Assessment{}, invalid("the assessment relies on a fact that does not exist")
		}
		if err != nil {
			return Assessment{}, err
		}
		if !(Fact{ExpiresAt: exp}).Current(now) {
			return Assessment{}, invalid("the assessment relies on a fact that has expired")
		}
		keys[k] = true
	}
	factList := make([]string, 0, len(keys))
	for k := range keys {
		factList = append(factList, k)
	}
	slices.Sort(factList)
	factsJSON, err := json.Marshal(factList)
	if err != nil {
		return Assessment{}, err
	}
	exp := ""
	if in.State == AssessNotAffected {
		exp = expires
	}
	zid, err := hostZabbixIDTx(ctx, tx, in.Host) // host binding (hostbind.go)
	if err != nil {
		return Assessment{}, err
	}
	ts := s.ts()
	res, err := tx.ExecContext(ctx,
		`INSERT INTO assessments(host,vuln_id,state,justification,note,actor,created_at,expires_at,facts,source,reason,image,zabbix_id) VALUES (?,?,?,?,?,?,?,?,?,?,'',?,?)`,
		in.Host, in.VulnID, in.State, in.Justification, in.Note, actor, ts, exp, string(factsJSON), SourceHuman, in.Image, zid)
	if err != nil {
		return Assessment{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Assessment{}, err
	}
	detail := fmt.Sprintf("cve=%s state=%s justification=%s expires=%s facts=%s note=%q", in.VulnID, in.State, in.Justification, exp, strings.Join(factList, ","), in.Note)
	if in.Image != "" {
		detail += " image=" + in.Image
	}
	if batch != "" {
		detail += " batch=" + batch
	}
	if err := s.appendAuditTx(ctx, tx, actor, "assess", in.Host, detail); err != nil {
		return Assessment{}, err
	}
	if err := insertEventTx(ctx, tx, ts, "assessed", in.Host, in.Image, in.VulnID, in.State, in.Justification, actor, in.Note, "", batch); err != nil {
		return Assessment{}, err
	}
	return Assessment{ID: id, Host: in.Host, Image: in.Image, VulnID: in.VulnID, State: in.State, Justification: in.Justification, Note: in.Note,
		Actor: actor, CreatedAt: ts, ExpiresAt: exp, Facts: factList, Source: SourceHuman,
		Active: in.State == AssessNotAffected}, nil
}

func insertEventTx(ctx context.Context, tx *sql.Tx, ts, kind, host, image, vuln, state, just, actor, note, reason, batch string) error {
	_, err := tx.ExecContext(ctx,
		`INSERT INTO assessment_events(ts,kind,host,image,vuln_id,state,justification,actor,note,reason,batch) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		ts, kind, host, image, vuln, state, just, actor, note, reason, batch)
	return err
}

// hostExistsTx: the host is in the inventory (an All scope accepts a vanished
// host in hostInScopeTx, which a fact must not).
func hostExistsTx(ctx context.Context, tx *sql.Tx, host string) error {
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosts WHERE name=?`, host).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return ErrHostNotVisible
	}
	return nil
}

// FactNeverExpires, as the days of SetFactScoped, records a fact without an
// expiry (valid until revoked). It is stored as an empty expires_at.
const FactNeverExpires = -1

// SetFactScoped records or changes a fact of a host (days: 0 = the default
// expiry, else 1..365, FactNeverExpires = no expiry). It reports whether an existing fact got a different
// value; every current assessment that relies on it goes back to
// under_investigation and a chat alert is queued. Confirming the same value
// again only renews the expiry.
func (s *Store) SetFactScoped(ctx context.Context, sc Scope, actor, host, key, value string, days int) (changed bool, err error) {
	if !factKeyRe.MatchString(key) {
		return false, invalid("invalid fact key")
	}
	if value, err = normalizeFactValue(value); err != nil {
		return false, err
	}
	var expires string // "" = never
	if days != FactNeverExpires {
		if expires, err = s.expiryFor(days); err != nil {
			return false, err
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := hostInScopeTx(ctx, tx, sc, host); err != nil {
		return false, err
	}
	if err := hostExistsTx(ctx, tx, host); err != nil {
		return false, err
	}
	if changed, err = s.setFactTx(ctx, tx, actor, host, key, value, expires, nil, ""); err != nil {
		return false, err
	}
	return changed, tx.Commit()
}

// setFactTx upserts a fact (value already normalized). A changed value reopens
// the dependents, except the assessments in skip (the ones being saved).
func (s *Store) setFactTx(ctx context.Context, tx *sql.Tx, actor, host, key, value, expires string, skip assessSkip, batch string) (changed bool, err error) {
	var old string
	err = tx.QueryRowContext(ctx, `SELECT value FROM host_facts WHERE host=?1 AND key=?2`, host, key).Scan(&old)
	exists := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if !exists {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM host_facts WHERE host=?`, host).Scan(&n); err != nil {
			return false, err
		}
		if n >= MaxFactsPerHost {
			return false, invalid("too many facts on this host")
		}
	}
	zid, err := hostZabbixIDTx(ctx, tx, host) // host binding (hostbind.go)
	if err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO host_facts(host,key,value,source,confirmed_by,confirmed_at,expires_at,zabbix_id) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)
		 ON CONFLICT(host,key) DO UPDATE SET value=excluded.value, source=excluded.source, confirmed_by=excluded.confirmed_by,
		   confirmed_at=excluded.confirmed_at, expires_at=excluded.expires_at, zabbix_id=excluded.zabbix_id`,
		host, key, value, SourceHuman, actor, s.ts(), expires, zid); err != nil {
		return false, err
	}
	changed = exists && old != value
	if err := s.appendAuditTx(ctx, tx, actor, "fact_set", host, fmt.Sprintf("key=%s value=%q expires=%s changed=%t", key, value, expires, changed)); err != nil {
		return false, err
	}
	if changed {
		if _, err := s.reopenDependentsTx(ctx, tx, host, key, "changed", skip, batch); err != nil {
			return false, err
		}
	}
	return changed, nil
}

// RevokeFactScoped removes a fact; the assessments that rely on it go back to
// under_investigation. ErrFactNotFound if the host has no such fact.
func (s *Store) RevokeFactScoped(ctx context.Context, sc Scope, actor, host, key string) error {
	if !factKeyRe.MatchString(key) {
		return invalid("invalid fact key")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := hostInScopeTx(ctx, tx, sc, host); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM host_facts WHERE host=?1 AND key=?2`, host, key)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrFactNotFound
	}
	if err := s.appendAuditTx(ctx, tx, actor, "fact_revoke", host, "key="+key); err != nil {
		return err
	}
	if _, err := s.reopenDependentsTx(ctx, tx, host, key, "revoked", nil, ""); err != nil {
		return err
	}
	return tx.Commit()
}

// reopenDependentsTx writes a system row (under_investigation, reason "fact K
// <why>") for every current assessment of the host that relies on the fact and
// is in state affected or not_affected and has not expired, queues the chat
// events and audits each. It returns how many it reopened.
func (s *Store) reopenDependentsTx(ctx context.Context, tx *sql.Tx, host, key, why string, skip assessSkip, batch string) (int, error) {
	now := s.nowStr()
	rows, err := tx.QueryContext(ctx, `SELECT `+assessCols+` FROM assessments a WHERE host=?1 AND id=(SELECT MAX(x.id) FROM assessments x WHERE x.host=a.host AND x.image=a.image AND x.vuln_id=a.vuln_id)`, host)
	if err != nil {
		return 0, err
	}
	defer rows.Close() // every return path; the early Close frees the single pool connection
	var cur []Assessment
	for rows.Next() {
		var a Assessment
		if err := scanAssessment(rows, &a, now); err != nil {
			_ = rows.Close()
			return 0, err
		}
		cur = append(cur, a)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, err
	}
	_ = rows.Close()
	zid, err := hostZabbixIDTx(ctx, tx, host) // host binding (hostbind.go)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, a := range cur {
		if skip[[2]string{a.Image, a.VulnID}] || a.State == AssessInvestigating || a.Expired || !slices.Contains(a.Facts, key) {
			continue
		}
		reason := "fact " + key + " " + why
		ts := s.ts()
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO assessments(host,vuln_id,state,justification,note,actor,created_at,expires_at,facts,source,reason,image,zabbix_id) VALUES (?,?,?,'','',?,?,'','[]',?,?,?,?)`,
			host, a.VulnID, AssessInvestigating, SystemActor, ts, SourceSystem, reason, a.Image, zid); err != nil {
			return 0, err
		}
		if err := s.appendAuditTx(ctx, tx, SystemActor, "assessment_reopened", host, fmt.Sprintf("cve=%s from=%s reason=%q image=%q", a.VulnID, a.State, reason, a.Image)); err != nil {
			return 0, err
		}
		if err := insertEventTx(ctx, tx, ts, "reopened", host, a.Image, a.VulnID, AssessInvestigating, "", SystemActor, "", reason, batch); err != nil {
			return 0, err
		}
		n++
	}
	if n > 0 {
		if err := s.refreshRollups(ctx, tx, []string{host}, rollupAssess); err != nil {
			return 0, err
		}
	}
	return n, nil
}

// SweepAssessments is the periodic job: facts whose expiry has passed are
// removed and the assessments that rely on them reopen (with the chat alert).
// It also drops old events. Expired assessments need no write: they count as
// open at read time. It is not reachable from the web layer. The facts of a
// retired host name (with '#', hostbind.go) stay for the audit trail and send
// no alert.
func (s *Store) SweepAssessments(ctx context.Context) (reopened int, err error) {
	type hk struct{ host, key string }
	expired, err := queryAll(ctx, s.q(), `SELECT host,key FROM host_facts WHERE expires_at<>'' AND expires_at<=?1 AND instr(host,'#')=0 ORDER BY host,key`,
		func(r *sql.Rows, v *hk) error { return r.Scan(&v.host, &v.key) }, s.nowStr())
	if err != nil {
		return 0, err
	}
	for _, f := range expired {
		n, err := s.expireFact(ctx, f.host, f.key)
		if err != nil {
			return reopened, err
		}
		reopened += n
	}
	if _, err = s.db.ExecContext(ctx, `DELETE FROM assessment_events WHERE ts<?`, s.now().Add(-eventKeep).UTC().Format(time.RFC3339Nano)); err != nil {
		return reopened, err
	}
	// expired assessments need no write, but the host rollups that counted them
	// are rewritten here (they are also corrected at read time)
	return reopened, s.RefreshRollups(ctx)
}

func (s *Store) expireFact(ctx context.Context, host, key string) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `DELETE FROM host_facts WHERE host=?1 AND key=?2 AND expires_at<>'' AND expires_at<=?3`, host, key, s.nowStr())
	if err != nil {
		return 0, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return 0, err // renewed in the meantime
	}
	if err := s.appendAuditTx(ctx, tx, SystemActor, "fact_expired", host, "key="+key); err != nil {
		return 0, err
	}
	n, err := s.reopenDependentsTx(ctx, tx, host, key, "expired", nil, "")
	if err != nil {
		return 0, err
	}
	return n, tx.Commit()
}

// currentAssessments returns the current package assessment of every (host, CVE) in sc.
func (s *Store) currentAssessments(ctx context.Context, sc Scope) (map[[2]string]*Assessment, error) {
	now := s.nowStr()
	as, err := queryAll(ctx, s.q(), `SELECT `+assessCols+` FROM assessments a WHERE a.image='' AND id=(SELECT MAX(x.id) FROM assessments x WHERE x.host=a.host AND x.image=a.image AND x.vuln_id=a.vuln_id)
 AND `+sc.cond("a.host", "?1"),
		func(r *sql.Rows, a *Assessment) error { return scanAssessment(r, a, now) }, sc.with(sc.json())...)
	if err != nil {
		return nil, err
	}
	out := make(map[[2]string]*Assessment, len(as))
	for i := range as {
		out[[2]string{as[i].Host, as[i].VulnID}] = &as[i]
	}
	return out, nil
}

// splitAssessed separates the findings that carry an active not_affected
// assessment (not open) from the rest.
func splitAssessed(gs []Finding) (open, assessed []Finding) {
	open = gs[:0:0]
	for _, g := range gs {
		if g.Assessment != nil && g.Assessment.Active {
			assessed = append(assessed, g)
		} else {
			open = append(open, g)
		}
	}
	return open, assessed
}

// ListAssessedScoped returns the grouped findings of host (a host in sc) that
// are currently assessed not affected, worst first. A host outside the scope
// has none.
func (s *Store) ListAssessedScoped(ctx context.Context, sc Scope, host string) ([]Finding, error) {
	// the common case: no current not_affected assessment on the host's package
	// findings, so nothing to load and group
	var n int
	if err := s.q().QueryRowContext(ctx, `SELECT COUNT(*) FROM (SELECT 1 FROM assessments WHERE host=?1 AND image='' AND state='not_affected' AND expires_at>?2 LIMIT 1)`, host, s.nowStr()).Scan(&n); err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, nil
	}
	gs, err := s.hostGroups(ctx, FindingFilter{Host: host, scope: sc})
	if err != nil {
		return nil, err
	}
	_, assessed := splitAssessed(gs)
	slices.SortFunc(assessed, compareFinding)
	return assessed, nil
}

// HostFactsScoped returns the facts of a host in sc, by key.
func (s *Store) HostFactsScoped(ctx context.Context, sc Scope, host string) ([]Fact, error) {
	return queryAll(ctx, s.q(), `SELECT host,key,value,source,confirmed_by,confirmed_at,expires_at FROM host_facts WHERE host=?1 AND `+hostScopeSQL("host", "?2")+` ORDER BY key`,
		func(r *sql.Rows, f *Fact) error {
			return r.Scan(&f.Host, &f.Key, &f.Value, &f.Source, &f.ConfirmedBy, &f.ConfirmedAt, &f.ExpiresAt)
		}, host, sc.json())
}

// AssessmentView is everything the assessment page shows for one (host, CVE).
type AssessmentView struct {
	Host, VulnID string
	// Image is the image repository of an image assessment, "" for packages.
	Image string
	// ImageFindings are the findings of the CVE in the containers of the host
	// running that repository (image assessments only).
	ImageFindings []ImageFindingRow
	// Findings are the grouped findings of the CVE on the host.
	Findings []Finding
	Current  *Assessment
	History  []Assessment // newest first
	Facts    []Fact
}

// AssessmentViewScoped reads the assessment page data. ok=false if the host is
// outside sc or the CVE is not a current finding of it (not distinguishable).
func (s *Store) AssessmentViewScoped(ctx context.Context, sc Scope, host, vuln string) (AssessmentView, bool, error) {
	return s.AssessmentViewImageScoped(ctx, sc, host, "", vuln)
}

// AssessmentViewImageScoped is AssessmentViewScoped for an image (a repository
// as ImageRepoOfScanRef returns it; "" = the host's package findings). For an
// image, ok=false also if the repository is invalid or no container of the host
// with it runs a digest that has the CVE.
func (s *Store) AssessmentViewImageScoped(ctx context.Context, sc Scope, host, image, vuln string) (AssessmentView, bool, error) {
	v := AssessmentView{Host: host, VulnID: vuln, Image: image}
	if vuln == "" || utf8.RuneCountInString(vuln) > maxVulnIDRunes || (image != "" && !validImageRepo(image)) {
		return v, false, nil
	}
	if image == "" {
		gs, err := s.hostGroups(ctx, FindingFilter{Host: host, Query: vuln, scope: sc})
		if err != nil {
			return v, false, err
		}
		for _, g := range gs {
			if g.VulnID == vuln {
				v.Findings = append(v.Findings, g)
			}
		}
		if len(v.Findings) == 0 {
			return v, false, nil
		}
		slices.SortFunc(v.Findings, compareFinding)
	} else {
		var err error
		if v.ImageFindings, err = s.imageFindingRows(ctx, sc, host, image, vuln); err != nil {
			return v, false, err
		}
		if len(v.ImageFindings) == 0 {
			return v, false, nil
		}
	}
	now := s.nowStr()
	var err error
	v.History, err = queryAll(ctx, s.q(), `SELECT `+assessCols+` FROM assessments WHERE host=?1 AND image=?3 AND vuln_id=?2 ORDER BY id DESC`,
		func(r *sql.Rows, a *Assessment) error { return scanAssessment(r, a, now) }, host, vuln, image)
	if err != nil {
		return v, false, err
	}
	if len(v.History) > 0 {
		v.Current = &v.History[0]
	}
	if v.Facts, err = s.HostFactsScoped(ctx, sc, host); err != nil {
		return v, false, err
	}
	return v, true, nil
}

// AssessmentEvent is a chat event: an assessment was saved ("assessed") or the
// system reopened one ("reopened").
type AssessmentEvent struct {
	EventID       int64
	TS            string
	Kind          string
	Host, VulnID  string
	State         string
	Justification string
	Actor         string
	Note          string
	Reason        string
	// Image is the image repository ("" = the host's packages). Batch is the id
	// of a bulk save ("" for a single one); all events of one batch are written
	// in one transaction.
	Image, Batch string
}

// AssessmentEventsAfter returns up to limit events with id > after, oldest
// first. A batch is never cut: if the last event belongs to one, the rest of it
// follows (so the result may be longer than limit).
func (s *Store) AssessmentEventsAfter(ctx context.Context, after int64, limit int) ([]AssessmentEvent, error) {
	const cols = `id,ts,kind,host,vuln_id,state,justification,actor,note,reason,image,batch`
	scan := func(r *sql.Rows, e *AssessmentEvent) error {
		return r.Scan(&e.EventID, &e.TS, &e.Kind, &e.Host, &e.VulnID, &e.State, &e.Justification, &e.Actor, &e.Note, &e.Reason, &e.Image, &e.Batch)
	}
	evs, err := queryAll(ctx, s.q(), `SELECT `+cols+` FROM assessment_events WHERE id>? ORDER BY id LIMIT ?`, scan, after, limit)
	if err != nil || len(evs) == 0 {
		return evs, err
	}
	if last := evs[len(evs)-1]; last.Batch != "" {
		rest, err := queryAll(ctx, s.q(), `SELECT `+cols+` FROM assessment_events WHERE batch=? AND id>? ORDER BY id`, scan, last.Batch, last.EventID)
		if err != nil {
			return nil, err
		}
		evs = append(evs, rest...)
	}
	return evs, nil
}

// AssessmentCursor returns the last assessment event id handed to target. A
// target seen for the first time starts at the current maximum, so existing
// history is not announced (like NotifyCursor).
func (s *Store) AssessmentCursor(ctx context.Context, target string) (int64, error) {
	return s.eventCursor(ctx, assessmentCursorSQL, target)
}

// AdvanceAssessmentCursor moves the cursor of target forward; never backwards.
func (s *Store) AdvanceAssessmentCursor(ctx context.Context, target string, eventID int64) error {
	return s.advanceCursor(ctx, assessmentCursorSQL, target, eventID)
}

var assessmentCursorSQL = cursorSQL{
	get:     `SELECT event_id FROM assessment_cursor WHERE target=?`,
	max:     `SELECT COALESCE(MAX(id),0) FROM assessment_events`,
	insert:  `INSERT INTO assessment_cursor(target,event_id,updated_at) VALUES (?,?,?)`,
	advance: `INSERT INTO assessment_cursor(target,event_id,updated_at) VALUES (?1,?2,?3) ON CONFLICT(target) DO UPDATE SET event_id=excluded.event_id, updated_at=excluded.updated_at WHERE excluded.event_id > assessment_cursor.event_id`,
}
