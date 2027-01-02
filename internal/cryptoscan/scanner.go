// Package cryptoscan is the active crypto inventory (docs/CRYPTO-EXPOSURE.md): read-only network
// probes (TLS, STARTTLS, SSH) that record every algorithm an endpoint offers. A probe is a
// handshake only: it never logs in and never sends credentials. What cannot be probed is
// recorded as UNKNOWN, never as clean.
package cryptoscan

import (
	"context"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"patchsight/internal/config"
	"patchsight/internal/cryptopolicy"
	"patchsight/internal/store"
)

// CryptoHostExcluded is the host status of an owner whose every address is excluded by config.
const CryptoHostExcluded = store.CryptoHostExcluded

// HostAddr is one inventoried host and its known addresses.
type HostAddr struct {
	Name string
	IPs  []string
}

// Options configures a Scanner.
type Options struct {
	Cfg    config.Crypto
	Assets []config.Asset
	Store  *store.Store
	// Hosts lists the inventoried hosts (name and IPs).
	Hosts func(ctx context.Context) ([]HostAddr, error)
	Log   *slog.Logger
	// Resolve and Dial are for tests; the defaults use the system resolver and net.Dialer.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	Dial    dialFunc
	Now     func() time.Time
}

// Scanner runs the probes on a schedule.
type Scanner struct {
	o Options
}

// New returns a Scanner. Cfg must be validated (config.Load does that).
func New(o Options) *Scanner {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Resolve == nil {
		o.Resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	if o.Dial == nil {
		d := &net.Dialer{Timeout: o.Cfg.Timeout.Duration}
		o.Dial = d.DialContext
	}
	return &Scanner{o: o}
}

// unit is one connection target: an address and a port with the way to talk to it.
type unit struct {
	ip       netip.Addr
	port     int
	kind     string // tls, ssh
	starttls string // "" = TLS at once
}

func (u unit) protocol() string {
	switch {
	case u.kind == "ssh":
		return "ssh"
	case u.starttls != "":
		return "starttls-" + u.starttls
	}
	return "tls"
}

// owner is a host, an asset or an explicit target and the addresses to probe.
type owner struct {
	kind, name string
	dnsName    string // SNI name ("" = none known)
	fixedPort  int
	fixedProto string
	ips        []netip.Addr
	note       string
	status     string // set when nothing can be probed
}

// Run probes on schedule until ctx ends. The first run waits for the rest of the interval when a
// recent run exists, else a short random delay.
func (s *Scanner) Run(ctx context.Context) {
	cfg := s.o.Cfg
	wait := time.Duration(rand.Int64N(int64(time.Minute))) // #nosec G404 -- schedule jitter, not security
	if f, err := s.o.Store.CryptoFleetCounts(ctx, store.AllScope); err == nil && f.LastProbe != "" {
		if t, err := time.Parse(time.RFC3339, f.LastProbe); err == nil {
			if rest := cfg.Interval.Duration - s.o.Now().Sub(t); rest > wait {
				wait = rest
			}
		}
	}
	s.o.Log.Info("crypto inventory on", "interval", cfg.Interval.Duration, "first_run_in", wait.Round(time.Second), "deep", cfg.DeepEnabled())
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if err := s.RunOnce(ctx); err != nil && ctx.Err() == nil {
			s.o.Log.Error("crypto inventory run failed", "err", err)
		}
		next := cfg.Interval.Duration
		if j := int64(cfg.Jitter.Duration); j > 0 {
			next += time.Duration(rand.Int64N(j)) // #nosec G404 -- schedule jitter, not security
		}
		timer.Reset(next)
	}
}

// RunOnce probes every owner once and stores the results.
func (s *Scanner) RunOnce(ctx context.Context) (err error) {
	start := s.o.Now()
	st := s.o.Store
	if _, err := st.ReevaluateCrypto(ctx); err != nil {
		return fmt.Errorf("re-evaluate policy: %w", err)
	}
	owners, err := s.owners(ctx)
	if err != nil {
		_ = st.RecordCryptoRun(ctx, start, s.o.Now(), 0, 0, err.Error())
		return err
	}
	var (
		mu                                  sync.Mutex
		endpoints, unreachable, failedStore int
		wg                                  sync.WaitGroup
	)
	sem := make(chan struct{}, s.o.Cfg.Concurrency)
	work := make(chan owner)
	workers := min(s.o.Cfg.Concurrency, max(len(owners), 1))
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ow := range work {
				p := s.probeOwner(ctx, ow, sem)
				if ctx.Err() != nil {
					continue
				}
				if err := st.RecordCryptoProbe(ctx, p); err != nil {
					s.o.Log.Error("crypto inventory: store result", "owner", ow.name, "err", err)
					mu.Lock()
					failedStore++
					mu.Unlock()
					continue
				}
				mu.Lock()
				endpoints += len(p.Endpoints)
				if len(p.Endpoints) == 0 {
					unreachable++
				}
				mu.Unlock()
			}
		}()
	}
feed:
	for _, ow := range owners {
		select {
		case work <- ow:
		case <-ctx.Done():
			break feed
		}
	}
	close(work)
	wg.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	keep := map[string]map[string]bool{store.CryptoOwnerHost: {}, store.CryptoOwnerAsset: {}, store.CryptoOwnerTarget: {}}
	for _, ow := range owners {
		keep[ow.kind][ow.name] = true
	}
	for kind, k := range keep {
		if err := st.PruneCryptoOwners(ctx, kind, k); err != nil {
			s.o.Log.Error("crypto inventory: prune", "kind", kind, "err", err)
		}
	}
	_ = st.PruneCryptoClosed(ctx, start.AddDate(0, 0, -180))
	if err := st.RefreshCryptoRollup(ctx); err != nil {
		s.o.Log.Error("crypto inventory: rollup", "err", err)
	}
	errText := ""
	if failedStore > 0 {
		errText = fmt.Sprintf("%d results could not be stored", failedStore)
	}
	_ = st.RecordCryptoRun(ctx, start, s.o.Now(), len(owners), endpoints, errText)
	s.o.Log.Info("crypto inventory run done", "owners", len(owners), "endpoints", endpoints, "no_reachable_port", unreachable, "took", s.o.Now().Sub(start).Round(time.Second))
	return nil
}

// owners builds the probe list from the inventory, the assets and the explicit targets.
func (s *Scanner) owners(ctx context.Context) ([]owner, error) {
	cfg := s.o.Cfg
	var out []owner
	hosts, err := s.o.Hosts(ctx)
	if err != nil {
		return nil, fmt.Errorf("list hosts: %w", err)
	}
	for _, h := range hosts {
		ow := owner{kind: store.CryptoOwnerHost, name: h.Name}
		if _, err := netip.ParseAddr(h.Name); err != nil && !strings.ContainsAny(h.Name, " /\x00") {
			ow.dnsName = h.Name
		}
		for _, ip := range h.IPs {
			if a, err := netip.ParseAddr(ip); err == nil {
				ow.ips = append(ow.ips, a.Unmap())
			}
		}
		if len(ow.ips) == 0 {
			ow.status, ow.note = store.CryptoHostNoAddr, "no address known for the host"
		}
		out = append(out, ow)
	}
	for _, a := range s.o.Assets {
		if a.Address == "" {
			continue
		}
		t, err := config.ParseCryptoAddress(a.Address)
		if err != nil {
			continue
		}
		out = append(out, s.fromAddress(ctx, store.CryptoOwnerAsset, a.ID, t))
	}
	for _, t := range cfg.ParsedTargets() {
		out = append(out, s.fromAddress(ctx, store.CryptoOwnerTarget, t.Name, t))
	}
	for i := range out {
		s.filter(&out[i])
	}
	return out, nil
}

func (s *Scanner) fromAddress(ctx context.Context, kind, name string, t config.CryptoTarget) owner {
	ow := owner{kind: kind, name: name, fixedPort: t.Port, fixedProto: t.Proto}
	if a, err := netip.ParseAddr(t.Host); err == nil {
		ow.ips = []netip.Addr{a.Unmap()}
		return ow
	}
	ow.dnsName = t.Host
	rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ips, err := s.o.Resolve(rctx, t.Host)
	if err != nil || len(ips) == 0 {
		ow.status, ow.note = store.CryptoHostNoAddr, "name does not resolve: "+t.Host
		return ow
	}
	slices.SortFunc(ips, func(a, b netip.Addr) int { return a.Compare(b) })
	for _, ip := range ips {
		if len(ow.ips) >= 4 {
			break
		}
		ow.ips = append(ow.ips, ip.Unmap())
	}
	return ow
}

func isPublic(a netip.Addr) bool {
	if a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return false
	}
	if a.Is4() {
		b := a.As4()
		if b[0] == 100 && b[1]&0xC0 == 64 { // 100.64.0.0/10 carrier-grade NAT
			return false
		}
	}
	return true
}

func matchList(list []string, name string, ip netip.Addr) bool {
	for _, e := range list {
		e = strings.TrimSpace(e)
		if strings.Contains(e, "/") {
			if p, err := netip.ParsePrefix(e); err == nil && p.Contains(ip) {
				return true
			}
			continue
		}
		if a, err := netip.ParseAddr(e); err == nil {
			if a.Unmap() == ip {
				return true
			}
			continue
		}
		if name != "" && strings.EqualFold(e, name) {
			return true
		}
	}
	return false
}

// filter drops excluded addresses and, unless allowed, public ones. When nothing is left the owner
// gets a status that the store shows as UNKNOWN with the reason.
func (s *Scanner) filter(ow *owner) {
	if ow.status != "" {
		return
	}
	cfg := s.o.Cfg
	var keep []netip.Addr
	var excluded, public, invalid int
	for _, ip := range ow.ips {
		names := []string{ow.dnsName, ow.name}
		switch {
		case ip.IsUnspecified() || ip.IsMulticast():
			invalid++
		case slices.ContainsFunc(names, func(n string) bool { return matchList(cfg.Exclude, n, ip) }):
			excluded++
		case isPublic(ip) && !cfg.ProbePublic && !slices.ContainsFunc(names, func(n string) bool { return matchList(cfg.PublicInclude, n, ip) }):
			public++
		default:
			keep = append(keep, ip)
		}
	}
	var notes []string
	if excluded > 0 {
		notes = append(notes, fmt.Sprintf("%d address(es) excluded by config", excluded))
	}
	if public > 0 {
		notes = append(notes, fmt.Sprintf("%d address(es) public, not opted in", public))
	}
	if invalid > 0 {
		notes = append(notes, fmt.Sprintf("%d address(es) invalid", invalid))
	}
	ow.ips = keep
	ow.note = strings.Join(notes, "; ")
	if len(keep) == 0 {
		switch {
		case public > 0:
			ow.status = store.CryptoHostPublic
			ow.note = "public, not opted in"
		case excluded > 0:
			ow.status = CryptoHostExcluded
		default:
			ow.status = store.CryptoHostNoAddr
		}
	}
}

// units lists the connections to try for one address.
func (s *Scanner) units(ow owner, ip netip.Addr) []unit {
	cfg := s.o.Cfg
	st := cfg.StartTLSMap()
	if ow.fixedPort > 0 {
		u := unit{ip: ip, port: ow.fixedPort, kind: "tls"}
		proto := ow.fixedProto
		if proto == "" {
			switch {
			case slices.Contains(cfg.SSHPorts, u.port):
				proto = "ssh"
			case st[u.port] != "":
				proto = st[u.port]
			default:
				proto = "tls"
			}
		}
		switch proto {
		case "tls":
		case "ssh":
			u.kind = "ssh"
		default:
			u.starttls = proto
		}
		return []unit{u}
	}
	var out []unit
	for _, p := range cfg.TLSPorts {
		out = append(out, unit{ip: ip, port: p, kind: "tls"})
	}
	ports := make([]int, 0, len(st))
	for p := range st {
		ports = append(ports, p)
	}
	slices.Sort(ports)
	for _, p := range ports {
		if !slices.Contains(cfg.TLSPorts, p) {
			out = append(out, unit{ip: ip, port: p, kind: "tls", starttls: st[p]})
		}
	}
	for _, p := range cfg.SSHPorts {
		out = append(out, unit{ip: ip, port: p, kind: "ssh"})
	}
	return out
}

type unitResult struct {
	u   unit
	out outcome
	eps []store.CryptoEndpointIn
}

// probeOwner probes all units of an owner (bounded by sem) and returns the result for the store.
func (s *Scanner) probeOwner(ctx context.Context, ow owner, sem chan struct{}) store.CryptoProbeIn {
	p := store.CryptoProbeIn{OwnerKind: ow.kind, Owner: ow.name, At: s.o.Now(), Status: ow.status, Note: ow.note}
	if ow.status != "" {
		return p
	}
	var units []unit
	for _, ip := range ow.ips {
		units = append(units, s.units(ow, ip)...)
	}
	p.Probed = len(units)
	res := make([]unitResult, len(units))
	var wg sync.WaitGroup
	for i, u := range units {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			res[i] = s.probeUnit(ctx, ow, u)
		}()
	}
	wg.Wait()
	for _, r := range res {
		switch r.out {
		case outOpen:
			p.Endpoints = append(p.Endpoints, r.eps...)
		case outTimeout:
			if r.u.ip.IsValid() {
				p.Timeouts = append(p.Timeouts, store.CryptoEndpointKey{IP: r.u.ip.String(), Port: r.u.port})
			}
		default:
			// outRefused (and any other outcome): nothing to record for the host
		}
	}
	if len(p.Endpoints) == 0 && p.Status == "" {
		p.Status = store.CryptoHostNoPort
	}
	return p
}

func (s *Scanner) probeUnit(ctx context.Context, ow owner, u unit) unitResult {
	r := unitResult{u: u}
	addr := net.JoinHostPort(u.ip.String(), strconv.Itoa(u.port))
	timeout := s.o.Cfg.Timeout.Duration
	switch u.kind {
	case "ssh":
		out, ep := (&sshProber{addr: addr, timeout: timeout, dial: s.o.Dial}).probe(ctx)
		r.out = out
		if out == outOpen {
			r.eps = append(r.eps, s.finish(ep, u, ""))
		}
	default:
		sni := ""
		if ow.kind != store.CryptoOwnerHost {
			sni = ow.dnsName // an asset or target by name: probe with its name
		}
		tp := &tlsProber{addr: addr, sni: sni, starttls: u.starttls, timeout: timeout, deep: s.o.Cfg.DeepEnabled(), dial: s.o.Dial}
		out, ep := tp.probe(ctx, u.protocol())
		r.out = out
		if out != outOpen {
			return r
		}
		r.eps = append(r.eps, s.finish(ep, u, sni))
		// A host: also ask with its name as SNI (a virtual host may answer with another certificate).
		if ow.kind == store.CryptoOwnerHost && ow.dnsName != "" && ep.Status == store.CryptoStatusOK && ctx.Err() == nil {
			tp2 := &tlsProber{addr: addr, sni: ow.dnsName, starttls: u.starttls, timeout: timeout, deep: false, dial: s.o.Dial}
			if out2, ep2 := tp2.probe(ctx, u.protocol()); out2 == outOpen && ep2.Status == store.CryptoStatusOK {
				r.eps = append(r.eps, s.finish(ep2, u, ow.dnsName))
			}
		}
	}
	return r
}

// finish sets the address fields and adds the port observation to an endpoint result.
func (s *Scanner) finish(ep store.CryptoEndpointIn, u unit, sni string) store.CryptoEndpointIn {
	ep.IP, ep.Port, ep.SNI, ep.Protocol = u.ip.String(), u.port, sni, u.protocol()
	if ep.Status == store.CryptoStatusOK {
		ep.Obs = append(ep.Obs, obs(cryptopolicy.CatPort, "tcp/"+strconv.Itoa(u.port), u.protocol(), 0, "", ""))
	}
	return ep
}
