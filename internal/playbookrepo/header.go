// Package playbookrepo reads the playbook repository (a Forgejo/Gitea repo)
// read-only and recommends playbooks for the problems PatchSight shows. It
// starts, writes and edits nothing. A playbook says what it is for in a header
// comment that humans review; playbooks without one may be described by the
// local AI, and that is always shown as "not reviewed".
package playbookrepo

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"patchsight/internal/playbook"
)

// Limits of the playbook metadata. They apply to headers and to AI answers alike.
const (
	MaxApps        = 20
	MaxDescRunes   = 200
	headerScanned  = 30   // lines looked at from the top of the file
	maxHeaderBytes = 1500 // one header line
)

var (
	appRe       = regexp.MustCompile(`^[a-z0-9][a-z0-9._+-]{0,63}$`)
	repoRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	branchRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$`)
	dirRe       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}(/[A-Za-z0-9][A-Za-z0-9._-]{0,63}){0,4}$`)
	fileNameRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)
	shaRe       = regexp.MustCompile(`^[0-9a-f]{40,64}$`)
	keyRe       = regexp.MustCompile(`^[a-z_]{1,20}$`)
	headerStart = regexp.MustCompile(`^\s*#\s*patchsight:`)
	// legacyHeader is the pre-rename header: no longer read, but reported so it is not mistaken for
	// "no header".
	legacyHeader = regexp.MustCompile(`^\s*#\s*patchwarden:`)
)

// ValidRepo reports whether s is an acceptable "owner/name".
func ValidRepo(s string) bool {
	return repoRe.MatchString(s) && !strings.Contains(s, "..")
}

// ValidBranch reports whether s is an acceptable branch name.
func ValidBranch(s string) bool {
	return branchRe.MatchString(s) && !strings.Contains(s, "..") && !strings.Contains(s, "//") && !strings.HasSuffix(s, "/") && !strings.HasSuffix(s, ".lock")
}

// ValidDir reports whether s is an acceptable directory inside the repository.
func ValidDir(s string) bool {
	return dirRe.MatchString(s) && !strings.Contains(s, "..")
}

// ValidFilePath reports whether s is an acceptable relative file path inside
// the repository (the same characters as ValidDir, no trailing slash).
func ValidFilePath(s string) bool {
	return ValidDir(s) && !strings.HasSuffix(s, "/") && !strings.HasPrefix(s, "/") && !strings.Contains(s, "//")
}

// Fixes lists the fix kinds a playbook can be declared for, in display order.
var Fixes = []string{playbook.FixOSUpdate, playbook.FixStackUpdate, playbook.FixDisableSvc, playbook.FixIPLimit, playbook.FixReboot, playbook.FixPackageRemove}

// Meta is what is known of what a playbook is for.
type Meta struct {
	Fixes       []string
	Apps        []string
	Description string
}

// ParseHeader looks for the header line in the first lines of the playbook.
// found is false when there is none. A header that is present but wrong returns
// found = true and an error whose text is safe to show (it never repeats the
// header's content).
func ParseHeader(text string) (m Meta, found bool, err error) {
	lines := strings.SplitN(text, "\n", headerScanned+1)
	if len(lines) > headerScanned {
		lines = lines[:headerScanned]
	}
	line := ""
	for _, l := range lines {
		l = strings.TrimRight(l, "\r")
		if legacyHeader.MatchString(l) {
			return Meta{}, true, errors.New(`legacy "# patchwarden:" header: rename it to "# patchsight:"`)
		}
		if !headerStart.MatchString(l) {
			continue
		}
		if found {
			return Meta{}, true, errors.New("more than one patchsight header line")
		}
		found, line = true, l
	}
	if !found {
		return Meta{}, false, nil
	}
	if len(line) > maxHeaderBytes {
		return Meta{}, true, errors.New("header line too long")
	}
	if !utf8.ValidString(line) {
		return Meta{}, true, errors.New("header is not valid UTF-8")
	}
	rest := line[strings.Index(line, ":")+1:] // after "patchsight:"
	seen := map[string]bool{}
	for {
		rest = strings.TrimLeft(rest, " \t;")
		if rest == "" {
			break
		}
		eq := strings.IndexByte(rest, '=')
		if eq < 0 {
			return Meta{}, true, errors.New("header: expected key=value")
		}
		key := strings.TrimSpace(rest[:eq])
		rest = rest[eq+1:]
		var val string
		if key == "description" {
			val, rest = rest, "" // the description takes the rest of the line (it may contain ";")
		} else if i := strings.IndexByte(rest, ';'); i >= 0 {
			val, rest = rest[:i], rest[i+1:]
		} else {
			val, rest = rest, ""
		}
		if seen[key] {
			return Meta{}, true, fmt.Errorf("header: %s given twice", safeKey(key))
		}
		seen[key] = true
		val = strings.TrimSpace(val)
		switch key {
		case "fixes":
			for _, f := range splitList(val) {
				if !playbook.ValidFixes(f) {
					return Meta{}, true, errors.New("header: unknown fix kind (allowed: " + strings.Join(Fixes, ", ") + ")")
				}
				m.Fixes = appendUnique(m.Fixes, f)
			}
		case "apps":
			for _, a := range splitList(val) {
				if !appRe.MatchString(a) {
					return Meta{}, true, errors.New("header: app names must be lower case a-z 0-9 . _ + - (max 64)")
				}
				m.Apps = appendUnique(m.Apps, a)
			}
			if len(m.Apps) > MaxApps {
				return Meta{}, true, fmt.Errorf("header: more than %d apps", MaxApps)
			}
		case "description":
			if err := checkDescription(val); err != nil {
				return Meta{}, true, errors.New("header: " + err.Error())
			}
			m.Description = val
		default:
			return Meta{}, true, fmt.Errorf("header: unknown key %s", safeKey(key))
		}
	}
	if len(m.Fixes) == 0 {
		return Meta{}, true, errors.New("header: fixes= is required")
	}
	sort.Strings(m.Apps)
	return m, true, nil
}

func safeKey(k string) string {
	if !keyRe.MatchString(k) {
		return "(invalid)"
	}
	return k
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func appendUnique(l []string, s string) []string {
	for _, x := range l {
		if x == s {
			return l
		}
	}
	return append(l, s)
}

// checkDescription accepts one line of printable text, at most MaxDescRunes.
// HTML characters are fine: the UI escapes them.
func checkDescription(s string) error {
	if s == "" {
		return errors.New("description is empty")
	}
	if !utf8.ValidString(s) {
		return errors.New("description is not valid UTF-8")
	}
	if utf8.RuneCountInString(s) > MaxDescRunes {
		return fmt.Errorf("description longer than %d characters", MaxDescRunes)
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return errors.New("description has a non-printable character")
		}
	}
	return nil
}

// ParseAI strictly validates the AI's JSON answer. It never fails the whole
// answer for one bad value: every invalid fix kind, app name or description is
// dropped. ok is false when no valid fix kind is left (the playbook is then not
// used at all).
func ParseAI(raw string) (m Meta, ok bool) {
	var v struct {
		Fixes       []string `json:"fixes"`
		Apps        []string `json:"apps"`
		Description string   `json:"description"`
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		return Meta{}, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Meta{}, false // trailing data
	}
	for _, f := range v.Fixes {
		if playbook.ValidFixes(f) {
			m.Fixes = appendUnique(m.Fixes, f)
		}
	}
	if len(m.Fixes) == 0 {
		return Meta{}, false
	}
	for _, a := range v.Apps {
		if appRe.MatchString(a) && len(m.Apps) < MaxApps {
			m.Apps = appendUnique(m.Apps, a)
		}
	}
	sort.Strings(m.Apps)
	d := strings.Join(strings.Fields(v.Description), " ")
	if l := strings.ToLower(d); checkDescription(d) == nil && !strings.Contains(l, "://") && !strings.Contains(l, "www.") {
		m.Description = d
	}
	return m, true
}
