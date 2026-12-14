// Package updatecover tells which scanned hosts the automatic OS update job
// does not cover. It reads the Semaphore template that runs the update (its
// inventory and its --limit), parses the Ansible inventory and matches
// PatchSight's hosts against the hosts that job really reaches. Everything
// fails closed: whatever cannot be understood is "unknown", never "covered".
package updatecover

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	maxInventoryBytes = 4 << 20
	maxHosts          = 20000
	maxPatternLen     = 255 // Ansible host names are short
	maxBracketGroups  = 4
	maxDepth          = 32
)

// Inventory is a parsed Ansible inventory.
type Inventory struct {
	// hosts maps the inventory host name (as written, lower-cased) to its entry.
	hosts map[string]*invHost
	// direct lists the hosts written in a group, children the child groups.
	direct   map[string]map[string]bool
	children map[string]map[string]bool
}

type invHost struct {
	name  string
	addrs []string // ansible_host values
}

func newInventory() *Inventory {
	return &Inventory{hosts: map[string]*invHost{}, direct: map[string]map[string]bool{}, children: map[string]map[string]bool{}}
}

// Hosts returns the inventory host names, sorted.
func (inv *Inventory) Hosts() []string {
	out := make([]string, 0, len(inv.hosts))
	for h := range inv.hosts {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

func (inv *Inventory) addHost(group, name, addr string) error {
	name = strings.ToLower(name)
	h := inv.hosts[name]
	if h == nil {
		if len(inv.hosts) >= maxHosts {
			return errors.New("inventory has too many hosts")
		}
		h = &invHost{name: name}
		inv.hosts[name] = h
	}
	if addr != "" {
		h.addrs = append(h.addrs, strings.ToLower(addr))
	}
	if inv.direct[group] == nil {
		inv.direct[group] = map[string]bool{}
	}
	inv.direct[group][name] = true
	return nil
}

// merge adds the hosts and groups of o to inv (several inventory files read as
// one, like ansible-playbook -i a -i b).
func (inv *Inventory) merge(o *Inventory) error {
	for name, h := range o.hosts {
		if len(h.addrs) == 0 {
			if err := inv.addHost("", name, ""); err != nil {
				return err
			}
		}
		for _, a := range h.addrs {
			if err := inv.addHost("", name, a); err != nil {
				return err
			}
		}
	}
	delete(inv.direct, "") // addHost needed a group; the real ones follow
	for g, hs := range o.direct {
		if inv.direct[g] == nil {
			inv.direct[g] = map[string]bool{}
		}
		for h := range hs {
			inv.direct[g][h] = true
		}
	}
	for g, cs := range o.children {
		for c := range cs {
			inv.addChild(g, c)
		}
	}
	return nil
}

func (inv *Inventory) addChild(parent, child string) {
	if inv.children[parent] == nil {
		inv.children[parent] = map[string]bool{}
	}
	inv.children[parent][child] = true
}

// groupHosts returns every host of the group, children included. "all" is
// every host. Unknown groups yield nil, ok=false.
func (inv *Inventory) groupHosts(group string) (map[string]bool, bool) {
	if group == "all" {
		out := map[string]bool{}
		for h := range inv.hosts {
			out[h] = true
		}
		return out, true
	}
	_, isDirect := inv.direct[group]
	_, isParent := inv.children[group]
	if !isDirect && !isParent && group != "ungrouped" {
		return nil, false
	}
	out := map[string]bool{}
	seen := map[string]bool{}
	var walk func(g string)
	walk = func(g string) {
		if seen[g] {
			return
		}
		seen[g] = true
		for h := range inv.direct[g] {
			out[h] = true
		}
		for c := range inv.children[g] {
			walk(c)
		}
	}
	walk(group)
	return out, true
}

// ParseINI parses an Ansible INI inventory.
func ParseINI(text string) (*Inventory, error) {
	if len(text) > maxInventoryBytes {
		return nil, errors.New("inventory too large")
	}
	inv := newInventory()
	section, kind := "ungrouped", "hosts"
	for n, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' && strings.HasSuffix(line, "]") && !looksLikeRange(line) {
			name := line[1 : len(line)-1]
			section, kind = name, "hosts"
			if i := strings.LastIndex(name, ":"); i >= 0 {
				switch name[i+1:] {
				case "children":
					section, kind = name[:i], "children"
				case "vars":
					section, kind = name[:i], "vars"
				}
			}
			continue
		}
		switch kind {
		case "vars":
			continue
		case "children":
			inv.addChild(strings.ToLower(section), strings.ToLower(firstField(line)))
			continue
		}
		fields := splitFields(line)
		if len(fields) == 0 {
			continue
		}
		hostPat := fields[0]
		addr := ""
		for _, f := range fields[1:] {
			if v, ok := strings.CutPrefix(f, "ansible_host="); ok {
				addr = strings.Trim(v, `"'`)
			}
		}
		names, err := expandHost(hostPat)
		if err != nil {
			return nil, fmt.Errorf("inventory line %d: %w", n+1, err)
		}
		for _, h := range names {
			a := addr
			if len(names) > 1 {
				a = "" // one address for a whole range makes no sense
			}
			if err := inv.addHost(strings.ToLower(section), h, a); err != nil {
				return nil, err
			}
		}
	}
	return inv, nil
}

// looksLikeRange: a line like "[a:c]x" never reaches here; a bare "[01:03]"
// host pattern line has no group header meaning only when it has no letters
// other than a range. Group headers never contain only digits and a colon.
func looksLikeRange(line string) bool {
	inner := line[1 : len(line)-1]
	if !strings.Contains(inner, ":") {
		return false
	}
	for _, p := range strings.Split(inner, ":") {
		if p == "" || strings.Trim(p, "0123456789") != "" {
			return false
		}
	}
	return true
}

func firstField(line string) string {
	f := splitFields(line)
	if len(f) == 0 {
		return ""
	}
	return f[0]
}

// splitFields splits on whitespace, honouring simple quotes, and drops a
// trailing comment.
func splitFields(line string) []string {
	var out []string
	var cur strings.Builder
	var quote rune
	in := false
	for _, r := range line {
		switch {
		case quote != 0:
			cur.WriteRune(r)
			if r == quote {
				quote = 0
			}
		case r == '"' || r == '\'':
			quote = r
			in = true
			cur.WriteRune(r)
		case r == ' ' || r == '\t':
			if in {
				out = append(out, cur.String())
				cur.Reset()
				in = false
			}
		case r == '#' && !in:
			return out
		default:
			in = true
			cur.WriteRune(r)
		}
	}
	if in {
		out = append(out, cur.String())
	}
	return out
}

// expandHost expands "host[01:03]" ranges (numeric with zero padding,
// alphabetic, optional stride) and strips a ":port" suffix.
func expandHost(p string) ([]string, error) {
	if len(p) > maxPatternLen {
		return nil, errors.New("host pattern too long")
	}
	if strings.Count(p, "[") > maxBracketGroups {
		return nil, errors.New("too many range groups in host pattern")
	}
	if !strings.Contains(p, "[") {
		return []string{stripPort(p)}, nil
	}
	i := strings.Index(p, "[")
	j := strings.Index(p[i:], "]")
	if j < 0 {
		// an IPv6 literal such as [::1]:22 or a broken range
		if a, err := netip.ParseAddr(strings.Trim(p, "[]")); err == nil {
			return []string{a.String()}, nil
		}
		return nil, errors.New("unbalanced range in host pattern")
	}
	j += i
	prefix, rng, rest := p[:i], p[i+1:j], p[j+1:]
	if prefix == "" && strings.Contains(rng, ":") && strings.Count(rng, ":") > 2 {
		// bracketed IPv6 with a port: [2001:db8::1]:22
		if a, err := netip.ParseAddr(rng); err == nil {
			return []string{a.String()}, nil
		}
	}
	parts := strings.Split(rng, ":")
	if len(parts) < 2 || len(parts) > 3 {
		return nil, errors.New("unsupported range in host pattern")
	}
	stride := 1
	if len(parts) == 3 {
		s, err := strconv.Atoi(parts[2])
		if err != nil || s < 1 {
			return nil, errors.New("bad range stride in host pattern")
		}
		stride = s
	}
	var items []string
	lo, hi := parts[0], parts[1]
	if a, errA := strconv.Atoi(lo); errA == nil {
		b, errB := strconv.Atoi(hi)
		if errB != nil || b < a || b-a > maxHosts {
			return nil, errors.New("bad numeric range in host pattern")
		}
		width := 0
		if len(lo) > 1 && lo[0] == '0' {
			width = len(lo)
		}
		for v := a; v <= b; v += stride {
			items = append(items, fmt.Sprintf("%0*d", width, v))
		}
	} else if len(lo) == 1 && len(hi) == 1 && hi[0] >= lo[0] {
		for c := lo[0]; c <= hi[0]; c += byte(stride) {
			items = append(items, string(rune(c)))
			if c+byte(stride) < c {
				break
			}
		}
	} else {
		return nil, errors.New("unsupported range in host pattern")
	}
	var out []string
	for _, it := range items {
		sub, err := expandHost(prefix + it + rest)
		if err != nil {
			return nil, err
		}
		out = append(out, sub...)
		if len(out) > maxHosts {
			return nil, errors.New("range too large")
		}
	}
	return out, nil
}

// stripPort removes ":port" from "host:22" (not from IPv6 literals).
func stripPort(h string) string {
	if strings.Count(h, ":") == 1 {
		host, port, _ := strings.Cut(h, ":")
		if _, err := strconv.Atoi(port); err == nil {
			return host
		}
	}
	return h
}

// ParseYAML parses an Ansible YAML inventory (all / children / hosts nesting).
func ParseYAML(text string) (*Inventory, error) {
	if len(text) > maxInventoryBytes {
		return nil, errors.New("inventory too large")
	}
	var root map[string]any
	if err := yaml.Unmarshal([]byte(text), &root); err != nil {
		return nil, errors.New("inventory is not valid YAML")
	}
	inv := newInventory()
	var walk func(name string, node any, depth int) error
	walk = func(name string, node any, depth int) error {
		if depth > maxDepth {
			return errors.New("inventory nested too deep")
		}
		m, ok := node.(map[string]any)
		if !ok {
			if node == nil {
				return nil
			}
			return errors.New("a group is not a mapping")
		}
		name = strings.ToLower(name)
		if hosts, ok := m["hosts"]; ok && hosts != nil {
			hm, ok := hosts.(map[string]any)
			if !ok {
				return errors.New("a group: hosts is not a mapping")
			}
			for h, vars := range hm {
				addr := ""
				if vm, ok := vars.(map[string]any); ok {
					if a, ok := vm["ansible_host"].(string); ok {
						addr = a
					}
				}
				names, err := expandHost(h)
				if err != nil {
					return err
				}
				for _, n := range names {
					a := addr
					if len(names) > 1 {
						a = ""
					}
					if err := inv.addHost(name, n, a); err != nil {
						return err
					}
				}
			}
		}
		if ch, ok := m["children"]; ok && ch != nil {
			cm, ok := ch.(map[string]any)
			if !ok {
				return errors.New("a group: children is not a mapping")
			}
			for c, sub := range cm {
				inv.addChild(name, strings.ToLower(c))
				if err := walk(c, sub, depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	for g, node := range root {
		if err := walk(g, node, 0); err != nil {
			return nil, err
		}
	}
	return inv, nil
}
