package updatecover

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// ErrLimitNotUnderstood is returned (wrapped) when the template arguments
// contain a limit or inventory option this package does not interpret.
var ErrLimitNotUnderstood = errors.New("limit not understood")

var simplePatternRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// LimitFromArgs extracts the --limit/-l value from ansible-playbook
// arguments. found=false means no limit. Options that change the inventory
// (-i, --inventory) or load the limit from a file are errors, as is a limit
// given more than once.
func LimitFromArgs(args []string) (limit string, found bool, err error) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		var v string
		isLimit := false
		switch {
		case a == "--limit" || a == "-l":
			isLimit = true
			if i+1 >= len(args) {
				return "", false, fmt.Errorf("%w: option without value", ErrLimitNotUnderstood)
			}
			i++
			v = args[i]
		case strings.HasPrefix(a, "--limit="):
			isLimit, v = true, strings.TrimPrefix(a, "--limit=")
		case strings.HasPrefix(a, "-l") && !strings.HasPrefix(a, "--") && len(a) > 2:
			isLimit, v = true, strings.TrimPrefix(strings.TrimPrefix(a, "-l"), "=")
		case a == "-i" || strings.HasPrefix(a, "--inventory") || (strings.HasPrefix(a, "-i") && !strings.HasPrefix(a, "--")):
			return "", false, fmt.Errorf("%w: arguments override the inventory (%s)", ErrLimitNotUnderstood, "-i")
		}
		if isLimit {
			if found {
				return "", false, fmt.Errorf("%w: limit given twice", ErrLimitNotUnderstood)
			}
			limit, found = v, true
		}
	}
	return limit, found, nil
}

// ApplyLimit returns the hosts of inv that the limit selects. An empty limit
// selects every host. Supported: host and group names, "all", comma or colon
// separation, "!x" exclusions and "&x" intersections. Wildcards, regular
// expressions (~), @file, subscripts and IPv6 are errors.
func ApplyLimit(inv *Inventory, limit string) (map[string]bool, error) {
	limit = strings.TrimSpace(limit)
	if limit == "" {
		all, _ := inv.groupHosts("all")
		return all, nil
	}
	if strings.Contains(limit, "::") {
		return nil, fmt.Errorf("%w: IPv6 address", ErrLimitNotUnderstood)
	}
	toks := strings.FieldsFunc(limit, func(r rune) bool { return r == ',' || r == ':' })
	var union map[string]bool
	var inters, excl []map[string]bool
	bad := func(t string) error {
		return fmt.Errorf("%w: pattern %q", ErrLimitNotUnderstood, t)
	}
	for _, t := range toks {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		kind := byte(0)
		if t[0] == '!' || t[0] == '&' {
			kind, t = t[0], t[1:]
		}
		if !simplePatternRe.MatchString(t) {
			return nil, bad(t)
		}
		set, ok := inv.groupHosts(strings.ToLower(t))
		if !ok {
			set = map[string]bool{}
			if h := inv.hosts[strings.ToLower(t)]; h != nil {
				set[h.name] = true
			}
		}
		switch kind {
		case '!':
			excl = append(excl, set)
		case '&':
			inters = append(inters, set)
		default:
			if union == nil {
				union = map[string]bool{}
			}
			for h := range set {
				union[h] = true
			}
		}
	}
	if union == nil {
		return nil, fmt.Errorf("%w: no positive pattern", ErrLimitNotUnderstood)
	}
	for _, s := range inters {
		for h := range union {
			if !s[h] {
				delete(union, h)
			}
		}
	}
	for _, s := range excl {
		for h := range s {
			delete(union, h)
		}
	}
	return union, nil
}
