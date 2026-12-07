package store

import "context"

// Overview is the numbers behind the charts on the host list. Every count is
// scoped like the host list itself (hostScopeSQL) and uses the same definition
// of an open finding: one CVE per source build (groupedSQL), findings with a
// current not_affected assessment left out, plus the findings of successfully
// scanned container images (as HostStatusScoped).
type Overview struct {
	// Packages: installed dpkg packages of the hosts in scope. Vulnerable have
	// at least one open OS finding; VulnerableRemote of those have at least one
	// open finding with remote_unauth set (network vector, no privileges).
	// Language packages and container contents are not in these numbers.
	// PackagesNotScanned are the packages without an open finding on hosts that
	// were never scanned or whose newest scan failed: unknown, not clean.
	Packages, PackagesVulnerable, PackagesVulnerableRemote, PackagesNotScanned int

	// Hosts by worst open severity. A host that is not fully visible and has no
	// open finding is NotCovered, never NoKnown. Unrated counts hosts whose worst
	// open finding has no usable severity.
	Hosts int
	// HostsCriticalNoAction of the HostsCritical have no critical with a fix on
	// a running kernel: only no-fix CVEs and/or old-kernel cleanup. The rest
	// (HostsCritical - HostsCriticalNoAction) have a critical they can fix now.
	// HostsCriticalReboot of the others have only fixed-but-reboot-pending
	// criticals beside those; HostsCriticalNoAction have neither.
	HostsCriticalReboot, HostsCriticalNoAction      int
	HostsCritical, HostsHigh, HostsMedium, HostsLow int
	HostsUnrated, HostsNoKnown, HostsNotCovered     int

	// Parked findings (park.go): no fix for more than ParkDays days (0 = parking
	// is off). They are left out of the open counts of the severity pie and
	// counted here instead: ParkedFindings host groups in all, ParkedCritical of
	// them critical, on HostsWithParked hosts. HostsOnlyParked have parked findings
	// and nothing else open (not even a container finding).
	ParkDays                         int
	ParkedFindings, ParkedCritical   int
	HostsWithParked, HostsOnlyParked int

	// Hosts with an open code-execution finding (impact code-exec, host or
	// scanned container image). Remote: at least one of them is remote_unauth.
	HostsCodeExecRemote, HostsCodeExecOther, HostsCodeExecNone int
	// CodeExecNotCovered of the CodeExecNone hosts are not fully visible: "no
	// known code execution finding" is not a clean statement for them.
	CodeExecNotCovered int
}

// hostFullyVisible reports whether nothing hides findings on the host: the
// last scan succeeded, and every inventory source is known, current and
// complete (CoverageState ok).
func hostFullyVisible(h HostStatus) bool {
	return h.ScanState == ScanOK && h.Findings != nil && h.CoverageState == StateOK
}

// OverviewScoped computes the Overview for the hosts in sc. An empty scope
// gives all zeros.
func (s *Store) OverviewScoped(ctx context.Context, sc Scope) (Overview, error) {
	rolls, err := s.rollups(ctx, sc)
	if err != nil {
		return Overview{}, err
	}
	hosts, err := s.hostStatus(ctx, sc, rolls)
	if err != nil {
		return Overview{}, err
	}
	return s.overview(hosts, rolls), nil
}

// HostsPage is the data of the host list page.
type HostsPage struct {
	Hosts []HostSummary
	// Overview is the chart data; OverviewErr is set when it failed (the host
	// list is still valid).
	Overview    Overview
	OverviewErr error
	// Uninventoried are the Zabbix hosts without PatchSight items in the scope. They are in
	// no other number of the page.
	Uninventoried []UninvHost
}

// HostsPageScoped is ListHostsScoped and OverviewScoped for the host list page,
// sharing the one read of the host rollups that both need.
func (s *Store) HostsPageScoped(ctx context.Context, sc Scope) (HostsPage, error) {
	rolls, err := s.rollups(ctx, sc)
	if err != nil {
		return HostsPage{}, err
	}
	hosts, err := s.listHosts(ctx, sc, rolls)
	if err != nil {
		return HostsPage{}, err
	}
	p := HostsPage{Hosts: hosts}
	if err := s.fillImageFindings(ctx, sc, p.Hosts); err != nil {
		return HostsPage{}, err
	}
	if p.Uninventoried, err = s.ListUninventoriedScoped(ctx, sc); err != nil {
		return HostsPage{}, err
	}
	var st []HostStatus
	if st, p.OverviewErr = s.hostStatus(ctx, sc, rolls); p.OverviewErr == nil {
		setActNow(p.Hosts, st)
		p.Overview = s.overview(st, rolls)
	}
	return p, nil
}

// overview counts the hosts (as HostStatus) from the host rollups.
func (s *Store) overview(hosts []HostStatus, rolls map[string]*hostRollup) Overview {
	var o Overview
	o.Hosts = len(hosts)
	o.ParkDays = s.parkDays

	gcs := make([]*groupCounts, len(hosts))
	ce := make([]int, len(hosts)) // 0 none, 1 code-exec, 2 remote code-exec
	for i, h := range hosts {
		r := rolls[h.Name]
		if r == nil {
			r = &hostRollup{}
		}
		gcs[i] = r.groupCounts()
		ce[i] = max(r.CEHost, r.CEImg)
		total, vuln, remote := r.PkgTotal, r.PkgVuln, r.PkgRemote
		o.Packages += total
		o.PackagesVulnerable += vuln
		o.PackagesVulnerableRemote += remote
		if h.ScanState != ScanOK {
			o.PackagesNotScanned += total - vuln // never scanned or the newest scan failed: not "no known"
		}
	}
	cs := make([]CriticalSplit, len(hosts))
	for i, h := range hosts {
		if r := rolls[h.Name]; r != nil {
			cs[i] = r.Split
		}
	}

	for i, h := range hosts {
		f := h.Findings
		// the parked host groups (never container findings) are not open: the host is judged by
		// what is left, and one with parked findings only is counted apart, never as clean
		var parked [5]int
		if c := gcs[i]; f != nil {
			for r := range c {
				parked[r] = c[r].parked
				o.ParkedFindings += c[r].parked
			}
			o.ParkedCritical += parked[0]
			if tot := parked[0] + parked[1] + parked[2] + parked[3] + parked[4]; tot > 0 {
				o.HostsWithParked++
			}
		}
		var open Severities
		if f != nil {
			open = Severities{f.Critical - parked[0], f.High - parked[1], f.Medium - parked[2], f.Low - parked[3], f.Unknown - parked[4]}
		}
		switch {
		case f != nil && open.Critical > 0:
			o.HostsCritical++
			// criticals from container images count as actionable (no fix data)
			hostCrit := 0
			hostCrit = gcs[i][0].n - gcs[i][0].parked
			if cs[i].Actionable == 0 && open.Critical <= hostCrit {
				if cs[i].RebootNeeded > 0 {
					o.HostsCriticalReboot++
				} else {
					o.HostsCriticalNoAction++
				}
			}
		case f != nil && open.High > 0:
			o.HostsHigh++
		case f != nil && open.Medium > 0:
			o.HostsMedium++
		case f != nil && open.Low > 0:
			o.HostsLow++
		case f != nil && open.Unknown > 0:
			o.HostsUnrated++
		case f != nil && parked != [5]int{}:
			o.HostsOnlyParked++
		case hostFullyVisible(h):
			o.HostsNoKnown++
		default:
			o.HostsNotCovered++
		}
		switch ce[i] {
		case 2:
			o.HostsCodeExecRemote++
		case 1:
			o.HostsCodeExecOther++
		default:
			o.HostsCodeExecNone++
			if !hostFullyVisible(h) {
				o.CodeExecNotCovered++
			}
		}
	}

	return o
}
