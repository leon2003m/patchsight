package updatecover

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	neturl "net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"patchsight/internal/runutil"
	"patchsight/internal/secret"
	"patchsight/internal/semaphore"
)

// State is the coverage answer for one host.
type State string

const (
	Covered    State = "covered"
	NotCovered State = "not-covered"
	Unknown    State = "unknown"
	Ignored    State = "ignored"
)

// Verdict is the answer for one host with a reason that is safe to show.
type Verdict struct {
	State  State
	Reason string
}

// Label is the UI text of the state.
func (v Verdict) Label() string {
	switch v.State {
	case Covered:
		return "covered"
	case NotCovered:
		return "NOT COVERED"
	case Ignored:
		return "ignored"
	}
	return "unknown"
}

// SortKey orders the column: NOT COVERED first, then unknown, then the rest.
func (v Verdict) SortKey() int {
	switch v.State {
	case NotCovered:
		return 0
	case Unknown:
		return 1
	case Ignored:
		return 2
	}
	return 3
}

// Source reads the update template and its inventory from Semaphore.
type Source interface {
	GetTemplate(ctx context.Context, id int) (semaphore.TemplateDef, error)
	GetInventory(ctx context.Context, id int) (semaphore.InventoryDef, error)
}

// Options configures a Checker.
type Options struct {
	Source     Source
	TemplateID int
	// FileURL is the URL template for file inventories; "{path}" is replaced
	// by the inventory's path in the repository. Empty = file inventories
	// are "unknown".
	FileURL   string
	FileToken secret.Secret // optional read token for FileURL
	HTTP      *http.Client
	Interval  time.Duration
	Ignore    []string // host names left out of the check
	// Hosts lists the hosts PatchSight scans (all tenants); used only to log
	// the counts after a refresh. Optional.
	Hosts func(context.Context) ([]HostID, error)
	Log   *slog.Logger
	Now   func() time.Time
}

// Checker refreshes the coverage in the background and answers lookups from
// memory (no network access on a page load).
type Checker struct {
	o  Options
	mu sync.RWMutex
	st snapshot
}

type snapshot struct {
	at      time.Time
	checked bool
	err     string // non-empty: nothing could be decided
	covered map[string]bool
	all     *Inventory
	idx     map[string][]string // identifier -> inventory host names
	ignore  map[string]bool
}

// New returns a Checker; Run starts the refresh loop.
func New(o Options) *Checker {
	if o.Interval <= 0 {
		o.Interval = time.Hour
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.HTTP == nil {
		o.HTTP = &http.Client{
			Timeout:       20 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	return &Checker{o: o}
}

// Run refreshes now and then every Interval until ctx ends.
func (c *Checker) Run(ctx context.Context) { runutil.Every(ctx, c.o.Interval, c.Refresh) }

// maxLoggedHosts bounds the not-covered host names in one log line.
const maxLoggedHosts = 50

// Refresh reads the template and inventory once and replaces the snapshot.
func (c *Checker) Refresh(ctx context.Context) {
	s := c.compute(ctx)
	c.mu.Lock()
	c.st = s
	c.mu.Unlock()
	if s.err != "" {
		c.o.Log.Warn("update coverage: refresh failed, all hosts unknown", "reason", s.err)
		c.logCounts(ctx)
		return
	}
	defer c.logCounts(ctx)
	c.o.Log.Info("update coverage refreshed", "inventory_hosts", len(s.all.hosts), "covered_hosts", len(s.covered))
}

func (c *Checker) logCounts(ctx context.Context) {
	if c.o.Hosts == nil {
		return
	}
	hosts, err := c.o.Hosts(ctx)
	if err != nil {
		c.o.Log.Warn("update coverage: listing hosts failed", "err", err)
		return
	}
	n := map[State]int{}
	var missing []string // named so the log alone says which hosts to add or ignore
	for _, h := range hosts {
		st := c.Verdict(h).State
		n[st]++
		if st == NotCovered && len(missing) < maxLoggedHosts {
			missing = append(missing, h.Name)
		}
	}
	sort.Strings(missing)
	c.o.Log.Info("update coverage", "covered", n[Covered], "not_covered", n[NotCovered], "unknown", n[Unknown], "ignored", n[Ignored],
		"not_covered_hosts", strings.Join(missing, ","))
}

func (c *Checker) compute(ctx context.Context) snapshot {
	s := snapshot{at: c.o.Now(), checked: true, ignore: map[string]bool{}}
	for _, h := range c.o.Ignore {
		s.ignore[strings.ToLower(h)] = true
	}
	fail := func(format string, a ...any) snapshot {
		s.err = fmt.Sprintf(format, a...)
		return s
	}
	tpl, err := c.o.Source.GetTemplate(ctx, c.o.TemplateID)
	if err != nil {
		return fail("reading the update template: %s", errText(err))
	}
	if tpl.InventoryID <= 0 {
		return fail("the update template has no inventory")
	}
	limit, _, err := LimitFromArgs(tpl.Arguments)
	if err != nil {
		return fail("%s", errText(err))
	}
	invDef, err := c.o.Source.GetInventory(ctx, tpl.InventoryID)
	if err != nil {
		return fail("reading the inventory: %s", errText(err))
	}
	var text string
	yamlFmt := false
	switch invDef.Type {
	case "static":
		text = invDef.Inventory
	case "static-yaml":
		text, yamlFmt = invDef.Inventory, true
	case "file":
		text, err = c.fetchFile(ctx, invDef.Inventory)
		if err != nil {
			return fail("fetching the file inventory: %s", errText(err))
		}
		lp := strings.ToLower(invDef.Inventory)
		yamlFmt = strings.HasSuffix(lp, ".yml") || strings.HasSuffix(lp, ".yaml")
	default:
		return fail("inventory type %q is not supported", safeToken(invDef.Type))
	}
	var inv *Inventory
	if yamlFmt {
		inv, err = ParseYAML(text)
	} else {
		inv, err = ParseINI(text)
	}
	if err != nil {
		return fail("inventory not understood: %s", errText(err))
	}
	cov, err := ApplyLimit(inv, limit)
	if err != nil {
		return fail("%s", errText(err))
	}
	s.all, s.covered = inv, cov
	s.idx = map[string][]string{}
	for name, h := range inv.hosts {
		for _, id := range identifiers(name, h.addrs) {
			s.idx[id] = append(s.idx[id], name)
		}
	}
	return s
}

func (c *Checker) fetchFile(ctx context.Context, path string) (string, error) {
	if c.o.FileURL == "" {
		return "", errors.New("the template uses a file inventory but update_coverage.file_url is not set")
	}
	if strings.Contains(path, "..") || strings.HasPrefix(path, "/") || strings.ContainsAny(path, "?#\\") {
		return "", errors.New("unacceptable inventory path")
	}
	u := strings.ReplaceAll(c.o.FileURL, "{path}", neturl.PathEscape(path))
	u = strings.ReplaceAll(u, "%2F", "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", errors.New("bad file_url")
	}
	if c.o.FileToken.IsSet() {
		req.Header.Set("Authorization", "token "+c.o.FileToken.Reveal())
	}
	resp, err := c.o.HTTP.Do(req)
	if err != nil {
		var ue *neturl.Error
		if errors.As(err, &ue) {
			err = ue.Err // drop the URL
		}
		return "", fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP status %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxInventoryBytes+1))
	if err != nil {
		return "", errors.New("read failed")
	}
	if len(b) > maxInventoryBytes {
		return "", errors.New("inventory too large")
	}
	return string(b), nil
}

// errText gives a reason fit for the UI and the log (no URLs, no secrets).
func errText(err error) string {
	if errors.Is(err, semaphore.ErrForbidden) {
		return "Semaphore denied the status token access (HTTP 401/403): the token's role cannot read templates or inventories"
	}
	return err.Error()
}

func safeToken(s string) string {
	if len(s) > 32 {
		s = s[:32]
	}
	return strings.Map(func(r rune) rune {
		if r < 33 || r > 126 {
			return '?'
		}
		return r
	}, s)
}

// HostID is what PatchSight knows of a host, for matching.
type HostID struct {
	Name       string
	ZabbixName string
	IPs        []string
}

// identifiers are the lookup keys of a host: full name, short name, and IPs
// (normalized). Keys are lower case.
func identifiers(name string, ips []string) []string {
	var out []string
	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			return
		}
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, "ip:"+a.Unmap().String())
			return
		}
		out = append(out, "n:"+s)
		if i := strings.Index(s, "."); i > 0 {
			out = append(out, "s:"+s[:i]) // short name of an FQDN
		}
	}
	add(name)
	for _, ip := range ips {
		add(ip)
	}
	return out
}

// domainOf is the lower case domain of an FQDN host name ("" for a short name
// or an IP address).
func domainOf(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if _, err := netip.ParseAddr(name); err == nil {
		return ""
	}
	if i := strings.Index(name, "."); i > 0 && i < len(name)-1 {
		return name[i+1:]
	}
	return ""
}

// Verdict answers for one host from the last refresh. It never does I/O.
func (c *Checker) Verdict(h HostID) Verdict {
	c.mu.RLock()
	s := c.st
	c.mu.RUnlock()
	if !s.checked {
		return Verdict{Unknown, "The update coverage has not been checked yet."}
	}
	if s.err != "" {
		return Verdict{Unknown, "Could not decide: " + s.err + "."}
	}
	if s.ignore[strings.ToLower(h.Name)] || s.ignore[strings.ToLower(h.ZabbixName)] {
		return Verdict{Ignored, "The host is on the update_coverage ignore list."}
	}
	matched := map[string]bool{}
	ids := identifiers(h.Name, h.IPs)
	domains := map[string]bool{} // the domains of our FQDN names
	for _, n := range []string{h.Name, h.ZabbixName} {
		if d := domainOf(n); d != "" {
			domains[d] = true
		}
	}
	if h.ZabbixName != "" {
		ids = append(ids, identifiers(h.ZabbixName, nil)...)
	}
	for _, id := range ids {
		if !strings.HasPrefix(id, "s:") { // two FQDNs sharing a first label are different hosts
			for _, inv := range s.idx[id] {
				matched[inv] = true
			}
		}
		switch {
		case strings.HasPrefix(id, "s:"):
			// FQDN of ours vs. a short name in the inventory
			for _, inv := range s.idx["n:"+id[2:]] {
				matched[inv] = true
			}
		case strings.HasPrefix(id, "n:") && !strings.Contains(id, "."):
			// short name of ours vs. an FQDN in the inventory. When our other name
			// (Name or ZabbixName) has a domain, the domain must be the same:
			// "db" known in Zabbix as "db.other.example" is not "db.example".
			for _, inv := range s.idx["s:"+id[2:]] {
				if len(domains) == 0 || domains[domainOf(inv)] {
					matched[inv] = true
				}
			}
		}
	}
	if len(matched) == 0 {
		return Verdict{NotCovered, "The host is not in the inventory of the update job."}
	}
	for inv := range matched {
		if s.covered[inv] {
			return Verdict{Covered, "The host is in the inventory and selected by the update job."}
		}
	}
	return Verdict{NotCovered, "The host is in the inventory but the update job's limit leaves it out."}
}
