package store

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"patchsight/internal/images"
	"slices"
	"strings"
)

// The flat container list (container -> image -> host) and the detail page of one image digest.

// ContainerListFilter selects and orders the rows of ContainerListScoped. Query is like ContainerFilter.Query.
// Sort is one of "name", "image", "host", "state", "scan", "findings"; anything else means name. Ties are
// broken by host and name.
type ContainerListFilter = ListFilter

// ListFilter is the query, sort and page of a server-sorted list.
type ListFilter struct {
	Query         string
	Sort          string
	Desc          bool
	Offset, Limit int
}

// ContainerListRow is one container with the image it runs.
type ContainerListRow struct {
	Host, Name, Compose, State string
	Ref, Digest                string
	// Scan, Reason and Limits are the scan state of the image (see ContainerImageRef): anything but
	// ImageScanned is not clean. Findings is the number of findings of the digest (valid for ImageScanned
	// and ImageLimited; assessments are not applied here).
	Scan, Reason string
	Limits       []string
	Findings     int
	StaleSince   string // set: the container is from the last list the host reported
}

// ContainerList is the answer of ContainerListScoped.
type ContainerList struct {
	Total int
	Rows  []ContainerListRow
	// Hosts, NoDockerHosts and StaleHosts are the host counts of ContainerInventory.
	Hosts, NoDockerHosts, StaleHosts int
}

func containerListOrder(sort string, desc bool) string {
	dir := map[bool]string{false: "ASC", true: "DESC"}[desc]
	var o string
	switch sort {
	case "image":
		o = "lower(c.image_ref) " + dir
	case "host":
		o = "c.host " + dir
	case "state":
		o = "c.state " + dir
	case "scan":
		o = `(CASE WHEN c.skip_reason<>'' OR c.scan_ref='' THEN 5 WHEN s.ok=1 THEN (CASE WHEN s.limits<>'' THEN 1 ELSE 0 END)
 WHEN s.ok=0 OR COALESCE(rr.error,'')<>'' THEN 3 ELSE 2 END) ` + dir
	case "findings":
		o = "findings " + dir
	default:
		o = "lower(c.name) " + dir
	}
	return o + ", c.host ASC, c.name ASC"
}

// ContainerListScoped lists the containers of the hosts in sc, one row per container, sorted and paged in SQL.
func (s *Store) ContainerListScoped(ctx context.Context, sc Scope, f ContainerListFilter) (ContainerList, error) {
	var out ContainerList
	var inv ContainerInventory
	if _, err := s.containerHostState(ctx, sc, &inv); err != nil {
		return out, err
	}
	out.Hosts, out.NoDockerHosts, out.StaleHosts = inv.Hosts, inv.NoDockerHosts, inv.StaleHosts
	q := strings.ToLower(strings.TrimSpace(f.Query))
	if r := []rune(q); len(r) > MaxContainerQueryRunes {
		q = string(r[:MaxContainerQueryRunes])
	}
	where := ` WHERE ` + hostScopeSQL("c.host", "?1") + ` AND (?2='' OR instr(lower(c.name),?2)>0 OR instr(lower(c.image_ref),?2)>0 OR instr(lower(c.compose_project),?2)>0 OR instr(lower(c.host),?2)>0)`
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM containers c`+where, sc.json(), q).Scan(&out.Total); err != nil {
		return out, err
	}
	limit := f.Limit
	if limit < 1 || limit > MaxContainerImagesPageSize {
		limit = MaxContainerImagesPage
	}
	var skip, scanRef, limits, errmsg string
	var ok int
	var err error
	out.Rows, err = queryAll(ctx, s.db, `
SELECT c.host,c.name,c.compose_project,c.state,c.image_ref,c.image_digest,c.scan_ref,c.skip_reason,c.stale_since,
  `+ctrScanOK+`, COALESCE(s.limits,''), `+ctrScanErr+`,
  COALESCE((SELECT SUM(n) FROM digest_counts d WHERE d.digest=c.image_digest AND s.ok=1),0) AS findings
FROM containers c `+ctrScanJoin+where+
		` ORDER BY `+containerListOrder(f.Sort, f.Desc)+` LIMIT ?3 OFFSET ?4`,
		func(r *sql.Rows, v *ContainerListRow) error {
			if err := r.Scan(&v.Host, &v.Name, &v.Compose, &v.State, &v.Ref, &v.Digest, &scanRef, &skip, &v.StaleSince, &ok, &limits, &errmsg, &v.Findings); err != nil {
				return err
			}
			v.Scan, v.Reason, v.Limits = imageScanState(skip, scanRef, ok, limits, errmsg)
			return nil
		}, sc.json(), q, limit, max(f.Offset, 0))
	return out, err
}

// ImageDetailFinding is one finding of an image digest.
type ImageDetailFinding struct {
	VulnID, Severity, Pkg, Installed, Fixed string
	Waiting                                 string // the fixed version of a finding that waits for upstream (Fixed is "")
	ActNow                                  bool
	Title                                   string
	// Ecosystem is os for an OS package, else pypi, npm, maven, golang ...; Path is the location in the image of
	// a language package.
	Ecosystem, Path string
}

// ImageDetail is the answer of ImageDetailScoped.
type ImageDetail struct {
	Digest string
	// Local: an older version scanned it from the package list of the host; Digest is then a content key.
	Local bool
	Found bool // some container in scope runs this digest
	// Refs are the image references (as the containers name them) with this digest.
	Refs []string
	// Scan, Reason, Limits, ScannedAt, DBVersion: the scan state of the digest (see ContainerImageRef).
	Scan, Reason, ScannedAt, DBVersion string
	Limits                             []string
	// Findings is one page of the open findings (assessed ones are counted in Assessed and not listed);
	// Total counts all open findings, Severities and ActNow too. Valid for ImageScanned and ImageLimited.
	Findings   []ImageDetailFinding
	Total      int
	Severities Severities
	ActNow     int
	Assessed   int
	// LangFindings are the open findings in language packages inside the image (pypi, npm, maven, golang ...),
	// worst first; LangTotal counts them. They are part of Total, Severities and ActNow too (a language finding
	// is an image finding like any other), and they never become apt fixes. Valid for ImageScanned and ImageLimited.
	LangFindings   []ImageLangFinding
	LangTotal      int
	LangSeverities Severities
	// LangUnknown: the findings are from a report that names no package type (Harbor), so which of them are
	// language findings is unknown: LangTotal is not a zero.
	LangUnknown bool
	// Uses are the containers of the digest on the hosts in scope (at most MaxContainerUses per page of
	// the image; UsesTotal is exact).
	Uses      []ContainerUse
	UsesTotal int
	Hosts     int
}

// ImageDetailScoped reads one image digest as seen from the hosts in sc: its containers, its scan state and
// one page of its findings. sort is one of "sev" (default, worst first then act-now), "cve", "pkg",
// "fixed", "act"; the sort runs over all findings before the page is cut. Found is false when no container
// in scope runs the digest (so a digest of another tenant is not revealed).
func (s *Store) ImageDetailScoped(ctx context.Context, sc Scope, digest, sort string, desc bool, offset, limit int) (ImageDetail, error) {
	d := ImageDetail{Digest: digest}
	hosts := map[string]bool{}
	refs := map[string]bool{}
	pairs := map[[2]string]bool{}
	var scanRef, skip string
	proven := false // a container in scope counts (ref_ok): only then the results of the digest apply
	cs, err := queryAll(ctx, s.db, `SELECT c.host,c.name,c.compose_project,c.state,c.stale_since,c.image_ref,c.scan_ref,c.skip_reason,c.ref_ok FROM containers c
 WHERE c.image_digest=?2 AND `+hostScopeSQL("c.host", "?1")+` ORDER BY c.host, c.name`,
		func(r *sql.Rows, v *ContainerUse) error {
			var ref, sref, sk string
			var rok int
			if err := r.Scan(&v.Host, &v.Name, &v.Compose, &v.State, &v.StaleSince, &ref, &sref, &sk, &rok); err != nil {
				return err
			}
			proven = proven || rok == 1
			hosts[v.Host] = true
			if !refs[ref] {
				refs[ref] = true
				d.Refs = append(d.Refs, ref)
			}
			pairs[[2]string{v.Host, ImageRepoOfScanRef(sref)}] = true
			scanRef, skip = cmp.Or(sref, scanRef), cmp.Or(sk, skip)
			return nil
		}, sc.json(), digest)
	if err != nil || len(cs) == 0 {
		return d, err
	}
	d.Found = true
	d.Local = images.IsLocalScanRef(scanRef)
	d.Uses = cs[:min(len(cs), MaxContainerUses)]
	d.UsesTotal, d.Hosts = len(cs), len(hosts)

	var ok int
	var limits, errmsg, source string
	err = s.db.QueryRowContext(ctx, `SELECT ok, limits, error, scanned_at, db_version, source FROM image_scans WHERE digest=?1`, digest).Scan(&ok, &limits, &errmsg, &d.ScannedAt, &d.DBVersion, &source)
	if errors.Is(err, sql.ErrNoRows) {
		ok, err = -1, nil
	}
	if err != nil {
		return d, err
	}
	if !proven { // the stored results of the digest are not proven for this scope
		ok, limits, errmsg, d.ScannedAt, d.DBVersion = ImageRefUnproven, "", "", "", ""
	}
	d.LangUnknown = strings.HasPrefix(source, SourceHarbor)
	d.Scan, d.Reason, d.Limits = imageScanState(skip, scanRef, ok, limits, errmsg)
	if d.Scan != ImageScanned && d.Scan != ImageLimited {
		return d, nil
	}

	cur, err := s.currentImageAssessments(ctx, sc, "")
	if err != nil {
		return d, err
	}
	if limit < 1 || limit > MaxContainerImagesPageSize {
		limit = MaxContainerImagesPage
	}
	if useImageDetailSQL {
		return d, s.imageDetailFindingsSQL(ctx, &d, digest, pairs, cur, sort, desc, offset, limit)
	}
	return d, s.imageDetailFindingsSlow(ctx, &d, digest, pairs, cur, sort, desc, offset, limit)
}

// imageDetailFindingsSlow is the old path: it reads every finding of the digest and sorts and cuts in Go. It is
// kept as the fallback and as the oracle of the tests (useImageDetailSQL switches it on).
func (s *Store) imageDetailFindingsSlow(ctx context.Context, d *ImageDetail, digest string, pairs map[[2]string]bool, cur map[[3]string]*Assessment, sort string, desc bool, offset, limit int) error {
	fs, err := queryAll(ctx, s.db, `SELECT f.vuln_id, f.severity, f.pkg, f.installed, f.fixed_version, f.title, f.ecosystem, f.path, f.waiting_fix, `+imageActSQL(s.thirdEPSSFloor())+` FROM image_findings f WHERE f.digest=?1`,
		func(r *sql.Rows, v *ImageDetailFinding) error {
			var act int
			err := r.Scan(&v.VulnID, &v.Severity, &v.Pkg, &v.Installed, &v.Fixed, &v.Title, &v.Ecosystem, &v.Path, &v.Waiting, &act)
			v.ActNow = act != 0
			return err
		}, digest)
	if err != nil {
		return err
	}
	open := fs[:0]
	for _, f := range fs {
		if allAssessed(pairs, cur, f.VulnID) {
			d.Assessed++
			continue
		}
		open = append(open, f)
		d.Severities.Add(f.Severity, 1)
		if f.ActNow {
			d.ActNow++
		}
		if f.Ecosystem != EcoOS {
			d.LangFindings = append(d.LangFindings, ImageLangFinding{Ecosystem: f.Ecosystem, Pkg: f.Pkg, Installed: f.Installed,
				VulnID: f.VulnID, Severity: f.Severity, Fixed: f.Fixed, Waiting: f.Waiting, Title: f.Title, Path: f.Path})
			d.LangSeverities.Add(f.Severity, 1)
		}
	}
	d.Total = len(open)
	d.LangTotal = len(d.LangFindings)
	sortImageLang(d.LangFindings)
	sortImageFindings(open, sort, desc)
	lo := min(max(offset, 0), len(open))
	d.Findings = open[lo:min(lo+limit, len(open))]
	return nil
}

// sortImageFindings orders findings by the whitelisted key (anything else means worst severity first, then
// act-now first). Ties are broken by CVE, package and installed version, so the order is stable.
func sortImageFindings(fs []ImageDetailFinding, key string, desc bool) {
	act := func(f ImageDetailFinding) int { return map[bool]int{true: 0, false: 1}[f.ActNow] }
	slices.SortStableFunc(fs, func(a, b ImageDetailFinding) int {
		var c int
		switch key {
		case "cve":
			c = strings.Compare(a.VulnID, b.VulnID)
		case "pkg":
			c = strings.Compare(a.Pkg, b.Pkg)
		case "fixed":
			c = strings.Compare(map[bool]string{true: "0", false: "1"}[a.Fixed != ""]+a.Fixed, map[bool]string{true: "0", false: "1"}[b.Fixed != ""]+b.Fixed)
		case "act":
			c = act(a) - act(b)
		default:
			c = severityRankOf(a.Severity) - severityRankOf(b.Severity)
			if c == 0 {
				c = act(a) - act(b)
			}
		}
		if desc {
			c = -c
		}
		if c != 0 {
			return c
		}
		return strings.Compare(a.VulnID+"\x00"+a.Pkg+"\x00"+a.Installed, b.VulnID+"\x00"+b.Pkg+"\x00"+b.Installed)
	})
}
