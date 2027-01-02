package web

import (
	"errors"
	"net/netip"
	"slices"
	"strings"

	"patchsight/internal/store"
)

// maxSubnetBytes bounds the subnet text field.
const maxSubnetBytes = 64

// parseSubnet parses a CIDR ("10.1.0.0/24", "2001:db8::/64"). The host bits
// are cleared. Zones and anything that is not a prefix are rejected.
func parseSubnet(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if len(s) > maxSubnetBytes {
		return netip.Prefix{}, errors.New("the subnet is too long: enter a CIDR such as 10.1.0.0/24")
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Addr().Zone() != "" {
		return netip.Prefix{}, errors.New("not a valid subnet in CIDR notation, for example 10.1.0.0/24 or 2001:db8::/64")
	}
	return p.Masked(), nil
}

// hostsInSubnet returns the names of the hosts with at least one IP in p, and
// the hosts with no known IP: those are included (not silently dropped) unless
// hideUnknown. unknown counts them (whether or not they are included).
func hostsInSubnet(hosts []store.HostSummary, p netip.Prefix, hideUnknown bool) (names []string, unknown int) {
	names = []string{} // non-nil: an empty match must stay "no host", not "no filter"
	for _, h := range hosts {
		if len(h.IPs) == 0 {
			unknown++
			if !hideUnknown {
				names = append(names, h.Name)
			}
			continue
		}
		for _, ip := range h.IPs {
			if a, err := netip.ParseAddr(ip); err == nil && p.Contains(a) {
				names = append(names, h.Name)
				break
			}
		}
	}
	return names, unknown
}

// seenNetworks lists the /24 (IPv4) and /64 (IPv6) networks of the known host
// IPs, sorted, for the subnet field's suggestions.
func seenNetworks(hosts []store.HostSummary) []string {
	var nets []netip.Prefix
	for _, h := range hosts {
		for _, ip := range h.IPs {
			a, err := netip.ParseAddr(ip)
			if err != nil {
				continue
			}
			bits := 64
			if a.Is4() {
				bits = 24
			}
			p, err := a.Prefix(bits)
			if err == nil && !slices.Contains(nets, p) {
				nets = append(nets, p)
			}
		}
	}
	slices.SortFunc(nets, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	out := make([]string, len(nets))
	for i, p := range nets {
		out[i] = p.String()
	}
	return out
}

// validVulnID accepts the characters of vulnerability ids (CVE-2026-1234, GHSA-..., DSA-...): the
// cve= parameter is a filter value and is echoed into links, so nothing else gets through.
func validVulnID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == '-' || c == '_' || c == '.' || c == ':') {
			return false
		}
	}
	return true
}
