package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"patchsight/internal/cryptopolicy"
)

// Bounds and defaults of [cryptography].
const (
	CryptoDefaultConcurrency = 16
	CryptoDefaultTimeout     = 5 * time.Second
	CryptoDefaultInterval    = 24 * time.Hour
	CryptoMinInterval        = time.Hour
	CryptoMaxInterval        = 168 * time.Hour
	CryptoDefaultJitter      = 10 * time.Minute
	// Age limit of a host's own cryptography scan (Zabbix item patchsight.crypto.host).
	CryptoDefaultAgentMaxAge = 72 * time.Hour
	CryptoMinAgentMaxAge     = 24 * time.Hour
	CryptoMaxAgentMaxAge     = 720 * time.Hour
)

// StartTLS protocols the prober can upgrade (see internal/cryptoscan/starttls).
var cryptoStartTLSProtos = []string{"smtp", "imap", "pop3", "ftp", "ldap", "postgres", "xmpp", "rdp"}

var cryptoTargetNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ProbeOn reports whether the network probe runs: only with an explicit network_probe = true. PatchSight
// does not connect to hosts unless the operator asks for it.
func (c Crypto) ProbeOn() bool { return c.NetworkProbe != nil && *c.NetworkProbe }

// ProbeWarn reports that the cryptography inventory is on and the legacy network probe is turned on.
// Start and doctor warn about it.
func (c Crypto) ProbeWarn() bool { return c.Enabled && c.ProbeOn() }

// ProbeOnWarning is the text of that warning.
const ProbeOnWarning = "network_probe = true: PatchSight connects to the hosts itself; this legacy probe will be removed, set network_probe = false"

func (c *Crypto) applyDefaults() {
	if len(c.TLSPorts) == 0 {
		c.TLSPorts = []int{443, 8443, 636, 993, 995, 465, 5986, 3269, 8006, 8007}
	}
	if len(c.STARTTLSPorts) == 0 {
		c.STARTTLSPorts = []string{"25=smtp", "587=smtp", "143=imap", "110=pop3", "21=ftp", "389=ldap", "5432=postgres", "5222=xmpp", "3389=rdp"}
	}
	if len(c.SSHPorts) == 0 {
		c.SSHPorts = []int{22}
	}
	if c.Deep == nil {
		t := true
		c.Deep = &t
	}
	if c.AgentMaxAge.Duration == 0 {
		c.AgentMaxAge.Duration = CryptoDefaultAgentMaxAge
	}
	if c.Concurrency == 0 {
		c.Concurrency = CryptoDefaultConcurrency
	}
	if c.Timeout.Duration == 0 {
		c.Timeout.Duration = CryptoDefaultTimeout
	}
	if c.Interval.Duration == 0 {
		c.Interval.Duration = CryptoDefaultInterval
	}
	if c.Jitter.Duration == 0 {
		c.Jitter.Duration = CryptoDefaultJitter
	}
}

// DeepEnabled reports the effective value of deep.
func (c Crypto) DeepEnabled() bool { return c.Deep == nil || *c.Deep }

// StartTLSMap returns the parsed starttls_ports (port -> protocol). Load has validated them.
func (c Crypto) StartTLSMap() map[int]string {
	m := map[int]string{}
	for _, e := range c.STARTTLSPorts {
		if p, proto, err := parseStartTLSPort(e); err == nil {
			m[p] = proto
		}
	}
	return m
}

func parseStartTLSPort(e string) (int, string, error) {
	port, proto, ok := strings.Cut(e, "=")
	if !ok {
		return 0, "", fmt.Errorf("%q must look like port=protocol", e)
	}
	p, err := strconv.Atoi(strings.TrimSpace(port))
	if err != nil || p < 1 || p > 65535 {
		return 0, "", fmt.Errorf("%q: port must be 1..65535", e)
	}
	proto = strings.TrimSpace(proto)
	for _, k := range cryptoStartTLSProtos {
		if k == proto {
			return p, proto, nil
		}
	}
	return 0, "", fmt.Errorf("%q: protocol must be one of %s", e, strings.Join(cryptoStartTLSProtos, ", "))
}

// CryptoTarget is one parsed probe target. Port 0 = every configured port. Proto is "" (guess from
// the port), "tls" (TLS at once), "ssh" or a STARTTLS protocol.
type CryptoTarget struct {
	Name  string
	Host  string
	Port  int
	Proto string
}

// ParseCryptoAddress parses "host[:port][/proto]" (an IPv6 address is written [2001:db8::1]:8006).
func ParseCryptoAddress(s string) (CryptoTarget, error) {
	var t CryptoTarget
	s = strings.TrimSpace(s)
	if strings.ContainsAny(s, "\x00\r\n \t") || s == "" {
		return t, fmt.Errorf("address %q is empty or has whitespace", s)
	}
	if hp, proto, ok := strings.Cut(s, "/"); ok {
		s = hp
		valid := proto == "tls" || proto == "ssh"
		for _, k := range cryptoStartTLSProtos {
			valid = valid || k == proto
		}
		if !valid {
			return t, fmt.Errorf("protocol %q must be tls, ssh or one of %s", proto, strings.Join(cryptoStartTLSProtos, ", "))
		}
		t.Proto = proto
	}
	host := s
	if strings.HasPrefix(s, "[") {
		h, p, err := net.SplitHostPort(s)
		if err != nil {
			if !strings.HasSuffix(s, "]") {
				return t, fmt.Errorf("address %q: %w", s, err)
			}
			host = strings.Trim(s, "[]")
		} else {
			host = h
			n, err := strconv.Atoi(p)
			if err != nil || n < 1 || n > 65535 {
				return t, fmt.Errorf("address %q: port must be 1..65535", s)
			}
			t.Port = n
		}
	} else if strings.Count(s, ":") == 1 {
		h, p, _ := strings.Cut(s, ":")
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return t, fmt.Errorf("address %q: port must be 1..65535", s)
		}
		host, t.Port = h, n
	}
	if host == "" {
		return t, fmt.Errorf("address %q has no host", s)
	}
	if _, err := netip.ParseAddr(host); err != nil && !cryptoHostRe.MatchString(host) {
		return t, fmt.Errorf("address %q: %q is not a host name or IP address", s, host)
	}
	t.Host = host
	return t, nil
}

var cryptoHostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]{0,251}[A-Za-z0-9])?$`)

// ParseCryptoTarget parses one targets entry: "name=host[:port][/proto]".
func ParseCryptoTarget(s string) (CryptoTarget, error) {
	name, addr, ok := strings.Cut(s, "=")
	if !ok || !cryptoTargetNameRe.MatchString(strings.TrimSpace(name)) {
		return CryptoTarget{}, fmt.Errorf("target %q must look like name=host[:port][/proto] (name: letters, digits, . _ -)", s)
	}
	t, err := ParseCryptoAddress(addr)
	if err != nil {
		return t, err
	}
	t.Name = strings.TrimSpace(name)
	return t, nil
}

// ParsedTargets returns the parsed targets entries (Load has validated them).
func (c Crypto) ParsedTargets() []CryptoTarget {
	var out []CryptoTarget
	for _, s := range c.Targets {
		if t, err := ParseCryptoTarget(s); err == nil {
			out = append(out, t)
		}
	}
	return out
}

// Policy builds the cryptography policy from the [[cryptography.rule]] blocks and the shipped rules.
func (c Crypto) Policy() (*cryptopolicy.Policy, error) {
	rules := make([]cryptopolicy.Rule, len(c.Rules))
	for i, r := range c.Rules {
		rules[i] = cryptopolicy.Rule(r)
	}
	return cryptopolicy.New(rules, c.ReplaceDefaultRules)
}

func checkPorts(key string, ports []int) error {
	for _, p := range ports {
		if p < 1 || p > 65535 {
			return fmt.Errorf("config: %s: port %d must be 1..65535", key, p)
		}
	}
	return nil
}

func checkHostOrCIDR(key string, l []string) error {
	for _, e := range l {
		e = strings.TrimSpace(e)
		if e == "" || strings.ContainsAny(e, "\x00\r\n \t") {
			return fmt.Errorf("config: %s: %q is empty or has whitespace", key, e)
		}
		if strings.Contains(e, "/") {
			if _, err := netip.ParsePrefix(e); err != nil {
				return fmt.Errorf("config: %s: %q is not a valid CIDR", key, e)
			}
		}
	}
	return nil
}

func (c *Config) validateCrypto() error {
	cr := c.Crypto
	if err := checkPorts("cryptography.tls_ports", cr.TLSPorts); err != nil {
		return err
	}
	if err := checkPorts("cryptography.ssh_ports", cr.SSHPorts); err != nil {
		return err
	}
	for _, e := range cr.STARTTLSPorts {
		if _, _, err := parseStartTLSPort(e); err != nil {
			return fmt.Errorf("config: cryptography.starttls_ports: %w", err)
		}
	}
	seen := map[string]bool{}
	for _, e := range cr.Targets {
		t, err := ParseCryptoTarget(e)
		if err != nil {
			return fmt.Errorf("config: cryptography.targets: %w", err)
		}
		if seen[t.Name] {
			return fmt.Errorf("config: cryptography.targets: name %q is used twice", t.Name)
		}
		seen[t.Name] = true
	}
	// A disabled section without network_probe is left alone: nothing is probed or promised there.
	if len(cr.Targets) > 0 && !cr.ProbeOn() && (cr.Enabled || cr.NetworkProbe != nil) {
		return errors.New("config: cryptography.targets needs the network probe: set network_probe = true or remove targets (targets are probed from PatchSight over the network)")
	}
	if d := cr.AgentMaxAge.Duration; d < CryptoMinAgentMaxAge || d > CryptoMaxAgentMaxAge {
		return errors.New("config: cryptography.agent_max_age must be between 24h and 720h")
	}
	if cr.Concurrency < 1 || cr.Concurrency > 256 {
		return errors.New("config: cryptography.concurrency must be 1..256")
	}
	if d := cr.Timeout.Duration; d < time.Second || d > time.Minute {
		return errors.New("config: cryptography.timeout must be between 1s and 60s")
	}
	if d := cr.Interval.Duration; d < CryptoMinInterval || d > CryptoMaxInterval {
		return errors.New("config: cryptography.interval must be between 1h and 168h")
	}
	if d := cr.Jitter.Duration; d < 0 || d > cr.Interval.Duration {
		return errors.New("config: cryptography.jitter must be between 0 and cryptography.interval")
	}
	if err := checkHostOrCIDR("cryptography.public_include", cr.PublicInclude); err != nil {
		return err
	}
	if err := checkHostOrCIDR("cryptography.exclude", cr.Exclude); err != nil {
		return err
	}
	if _, err := cr.Policy(); err != nil {
		return fmt.Errorf("config: cryptography.rule: %w", err)
	}
	return nil
}
