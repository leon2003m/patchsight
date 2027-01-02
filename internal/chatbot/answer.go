package chatbot

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"patchsight/internal/advisory"
	"patchsight/internal/llm"
	"patchsight/internal/notify"
	"patchsight/internal/store"
	"patchsight/internal/vulncheck"
)

const (
	articleCacheTTL = time.Hour
	maxProductsRun  = 10 // products looked up per CVE or article
	maxProductLines = 6
	maxVersionsText = 6
)

// publicLink returns public_url + path if it passes the link policy, else "".
func (b *Bot) publicLink(path string) string {
	l := notify.JoinLink(b.o.PublicURL, path)
	if b.link.Check(l) != nil {
		return ""
	}
	return l
}

func plural(n int, one, many string) string {
	if n == 1 {
		return strconv.Itoa(n) + " " + one
	}
	return strconv.Itoa(n) + " " + many
}

// compose builds the reply for a message. It returns nil only if there is
// nothing to say.
func (b *Bot) compose(ctx context.Context, room Room, cves []string, urls []*url.URL, limits []*line) *reply {
	rp := &reply{}

	// Article links come first: they need the network and the allowlist, not the
	// database, so their notes survive a database failure.
	notes := limits
	var products []llm.ArticleProduct
	for _, u := range urls {
		facts, note := b.readArticle(ctx, u)
		notes = append(notes, note)
		if facts == nil {
			continue
		}
		for _, c := range facts.CVEs {
			if len(cves) < maxCVEsPerMessage && !slices.Contains(cves, c) {
				cves = append(cves, c)
			}
		}
		products = append(products, facts.Products...)
	}
	if len(products) > llm.MaxArticleProducts {
		products = products[:llm.MaxArticleProducts]
	}

	chk := &vulncheck.Checker{Store: b.o.Store, Scope: room.Scope}
	if err := chk.Prepare(ctx); err != nil {
		b.o.Log.Error("chatbot lookup failed", "err", err)
		for _, n := range notes {
			rp.add(n)
		}
		rp.add(newLine().T("I could not read PatchSight's data just now. Please try again later."))
		return rp
	}
	gaps, _ := chk.Coverage(ctx)

	var secs []section
	anyNotFound := false
	for _, id := range cves {
		s, nf := b.cveSection(ctx, chk, room, id)
		anyNotFound = anyNotFound || nf
		secs = append(secs, s)
	}
	for _, p := range products {
		secs = append(secs, b.productSection(ctx, room, p))
		anyNotFound = true // an article product answer needs the coverage caveat too
	}

	caveat := ""
	if anyNotFound {
		caveat = gaps.Text()
		if r := []rune(caveat); len(r) > maxCaveatRunes {
			caveat = string(r[:maxCaveatRunes]) + "..."
		}
	}
	for _, n := range notes {
		rp.add(n)
	}
	if len(secs) == 0 && len(notes) == 0 {
		return nil
	}
	budget := maxReplyRunes - len([]rune(caveat)) - rp.runes()
	if len(secs) > 0 {
		per := max(budget/len(secs), 250)
		for _, s := range secs {
			rp.lines = append(rp.lines, s.fit(per)...)
		}
	}
	if caveat != "" {
		rp.add(newLine().B("Coverage: ").U(caveat, maxCaveatRunes+3))
	}
	return rp
}

// ---- CVE ----

func (b *Bot) cveSection(ctx context.Context, chk *vulncheck.Checker, room Room, id string) (section, bool) {
	foot := newLine().T("Details: ")
	if l := b.publicLink("/vulns?q=" + url.QueryEscape(id)); l != "" {
		foot.Link(l)
	} else {
		foot.T("open PatchSight and search for " + id)
	}
	r, err := chk.CVE(ctx, id)
	if err != nil {
		b.o.Log.Error("chatbot lookup failed", "err", err)
		return section{head: newLine().B(id).T(": the lookup failed, please try again later."), foot: foot}, false
	}
	if r.Status == "affected" {
		return b.affectedSection(r, id, foot), false
	}
	dbv, _ := b.o.Store.ScanDBVersionScoped(ctx, room.Scope)
	head := newLine().B(id).T(": no visible host runs a vulnerable version of the software in this CVE")
	if dbv != "" {
		head.T(" (Trivy DB ").U(dbv, 40).T(")")
	} else {
		head.T(" (no scan has finished yet)")
	}
	head.T(". This is not a statement that nothing is affected.")
	s := section{head: head, foot: foot}
	if r.AssessedNotAffected > 0 {
		s.body = append(s.body, newLine().T(plural(r.AssessedNotAffected, "finding matches", "findings match")+" but "+
			map[bool]string{true: "is", false: "are"}[r.AssessedNotAffected == 1]+" assessed not affected on the host."))
	}
	s.body = append(s.body, b.stage2(ctx, room, id)...)
	return s, true
}

func (b *Bot) affectedSection(r vulncheck.CheckResult, id string, foot *line) section {
	hosts := map[string]bool{}
	for _, a := range r.Affected {
		hosts[a.Host] = true
	}
	head := newLine().B(id).T(": AFFECTED. ")
	n := len(hosts)
	atLeast := ""
	if r.Truncated {
		atLeast = "at least "
	}
	head.T(atLeast + plural(r.AffectedTotal, "finding", "findings") + " on " + atLeast + plural(n, "host", "hosts") + " run a vulnerable version.")
	s := section{head: head, foot: foot}
	if len(r.Affected) > 0 && r.Affected[0].Title != "" {
		s.body = append(s.body, newLine().T("Advisory: ").U(r.Affected[0].Title, maxTitleRunes))
	}
	for i, a := range r.Affected {
		if i >= maxHostLines {
			s.body = append(s.body, newLine().T("and "+plural(r.AffectedTotal-maxHostLines, "more finding", "more findings")+"."))
			break
		}
		l := newLine().T("- ").U(a.Host, maxFieldRunes).T(": ").U(a.Package, maxFieldRunes).T(" ").U(a.Installed, maxFieldRunes)
		if a.FixedVersion != "" {
			l.T(" (fixed in ").U(a.FixedVersion, maxFieldRunes).T(")")
		} else {
			l.T(" (no fix yet)")
		}
		l.T(", tier ").U(a.Tier, 20)
		if a.Container != "" {
			l.T(", in container ").U(a.Container, maxFieldRunes)
		} else {
			l.T(", on the host")
		}
		if a.ProposalID > 0 {
			if pl := b.publicLink("/proposals/" + strconv.FormatInt(a.ProposalID, 10)); pl != "" {
				l.T(", open proposal ").Link(pl)
			}
		}
		s.body = append(s.body, l)
	}
	if r.AssessedNotAffected > 0 {
		s.body = append(s.body, newLine().T(plural(r.AssessedNotAffected, "more finding is", "more findings are")+" assessed not affected on the host."))
	}
	return s
}

// ---- inventory match (stage 2 and articles) ----

// instRow is one place where a product is installed.
type instRow struct {
	Host, Kind, Version string
}

// candidates are the names a product may have in our inventory: the name
// itself and the common Debian forms (dash for underscore, lib<name>,
// <name>-common). Source packages are matched by the inventory lookup.
func candidates(product string) []string {
	p := strings.ToLower(strings.TrimSpace(product))
	if p == "" {
		return nil
	}
	var out []string
	for _, base := range []string{p, strings.ReplaceAll(p, "_", "-"), strings.ReplaceAll(strings.ReplaceAll(p, " ", "-"), "_", "-")} {
		for _, c := range []string{base, "lib" + base, base + "-common"} {
			if !slices.Contains(out, c) {
				out = append(out, c)
			}
		}
	}
	return out
}

// findInstalled looks the product up in the OS and language packages, the
// detected applications and the container images of the room's scope.
func (b *Bot) findInstalled(ctx context.Context, room Room, product string) ([]instRow, error) {
	names := candidates(product)
	if len(names) == 0 {
		return nil, nil
	}
	is := func(n string) bool {
		return slices.ContainsFunc(names, func(w string) bool { return strings.EqualFold(n, w) })
	}
	chk := &vulncheck.Checker{Store: b.o.Store, Scope: room.Scope}
	inst, _, err := chk.Installed(ctx, names...)
	if err != nil {
		return nil, err
	}
	var rows []instRow
	for _, p := range inst {
		rows = append(rows, instRow{p.Host, p.Kind, p.Version})
	}
	apps, err := b.o.Store.AppInstancesScoped(ctx, room.Scope)
	if err != nil {
		return nil, err
	}
	for _, a := range apps {
		if is(a.Name) {
			rows = append(rows, instRow{a.Host, "application", a.Version})
		}
	}
	ci, err := b.o.Store.ContainerInventoryScoped(ctx, room.Scope, store.ContainerFilter{Query: strings.ToLower(product)})
	if err != nil {
		return nil, err
	}
	for _, img := range ci.Images {
		seg := img.Repo
		if i := strings.LastIndex(seg, "/"); i >= 0 {
			seg = seg[i+1:]
		}
		if !is(seg) {
			continue
		}
		for _, ref := range img.Refs {
			tag := ""
			if i := strings.LastIndex(ref.Ref, ":"); i > strings.LastIndex(ref.Ref, "/") {
				tag = ref.Ref[i+1:]
				if j := strings.Index(tag, "@"); j >= 0 {
					tag = tag[:j]
				}
			}
			for _, u := range ref.Uses {
				rows = append(rows, instRow{u.Host, "container", tag})
			}
		}
	}
	return rows, nil
}

// hostsOf lists the distinct hosts of the rows.
func hostsOf(rows []instRow) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range rows {
		if !seen[r.Host] {
			seen[r.Host] = true
			out = append(out, r.Host)
		}
	}
	return out
}

func distinctHosts(rows []instRow) int {
	h := map[string]bool{}
	for _, r := range rows {
		h[r.Host] = true
	}
	return len(h)
}

func versionsText(rows []instRow) string {
	seen := map[string]bool{}
	var vs []string
	for _, r := range rows {
		v := r.Version
		if v == "" {
			v = "unknown"
		}
		if !seen[v] {
			seen[v] = true
			vs = append(vs, v)
		}
	}
	sort.Strings(vs)
	more := 0
	if len(vs) > maxVersionsText {
		more = len(vs) - maxVersionsText
		vs = vs[:maxVersionsText]
	}
	s := strings.Join(vs, ", ")
	if more > 0 {
		s += " and " + strconv.Itoa(more) + " more"
	}
	return s
}

// stage2 says what the NVD data adds for a CVE without findings.
func (b *Bot) stage2(ctx context.Context, room Room, id string) []*line {
	cannot := []*line{newLine().T("I cannot tell which software this CVE is about (no NVD data), so a missing finding does not show whether we run the product.")}
	if b.o.NVD == nil {
		return cannot
	}
	info, err := b.o.NVD.Lookup(ctx, id)
	if err != nil {
		b.o.Log.Debug("chatbot: NVD lookup failed", "err", err)
		return cannot
	}
	if !info.Known {
		return []*line{newLine().T("NVD does not know this CVE id (it may be mistyped or very new); I cannot tell which software it is about.")}
	}
	if len(info.Products) == 0 {
		return []*line{newLine().T("NVD names no affected software for this CVE yet; I cannot tell which software it is about.")}
	}
	var matched, unmatched []*line
	checked := info.Products
	if len(checked) > maxProductsRun {
		checked = checked[:maxProductsRun]
	}
	for _, p := range checked {
		rows, err := b.findInstalled(ctx, room, p.Product)
		if err != nil {
			b.o.Log.Error("chatbot lookup failed", "err", err)
			return cannot
		}
		if len(rows) == 0 {
			unmatched = append(unmatched, newLine().T("- ").U(p.Product, maxFieldRunes).T(" (from NVD) is not installed on any visible host under that name (package names may differ)."))
			continue
		}
		l := newLine().T("- ").U(p.Product, maxFieldRunes).T(" is installed on "+plural(distinctHosts(rows), "host", "hosts")+" (versions ").
			U(versionsText(rows), 200).T("); none of them is a known vulnerable version per our scanner. This is a name match and may be wrong, " +
			"so the software might still be affected.")
		if len(p.Ranges) > 0 {
			l.T(" NVD lists affected versions: ").U(strings.Join(p.Ranges, "; "), 200).T(".")
		}
		matched = append(matched, l)
	}
	lines := slices.Concat(matched, unmatched)
	if len(lines) > maxProductLines {
		lines = lines[:maxProductLines]
	}
	if n := len(info.Products) - len(lines); n > 0 {
		lines = append(lines, newLine().T("and "+plural(n, "more product", "more products")+" named by NVD."))
	}
	return lines
}

// ---- articles ----

// readArticle fetches and reads one link. It returns the facts (nil if the
// article could not be read) and a note line for the reply.
func (b *Bot) readArticle(ctx context.Context, u *url.URL) (*llm.ArticleFacts, *line) {
	dom := u.Hostname()
	f := b.o.Fetcher
	if f == nil {
		return nil, newLine().T("link not fetched: ").U(dom, 80).T(" is not on the article allowlist")
	}
	notAllowed := func(na *NotAllowedError) *line {
		if na.Reason == "scheme" {
			return newLine().T("link not fetched: only https links are read (").U(na.Domain, 80).T(")")
		}
		l := newLine().T("link not fetched: ").U(na.Domain, 80).T(" is not on the article allowlist")
		if na.Via != "" {
			l.T(" (via ").U(na.Via, 80).T(")")
		}
		return l
	}
	via := ""
	// A redirector's own page is never read as an article: only its redirect chain is followed.
	if f.IsRedirector(u) {
		final, err := f.Resolve(ctx, u)
		if err != nil {
			var na *NotAllowedError
			if errors.As(err, &na) {
				return nil, notAllowed(na)
			}
			b.o.Log.Debug("chatbot: short link not resolved", "err", err)
			return nil, newLine().T("Link ").U(dom, 80).T(": could not resolve the short link.")
		}
		via, u, dom = dom, final, final.Hostname()
	}
	label := func() *line {
		l := newLine().T("Article ").U(dom, 80)
		if via != "" {
			l.T(" (via ").U(via, 80).T(")")
		}
		return l
	}
	readNote := func(fc *llm.ArticleFacts) *line {
		if b.o.Extractor == nil {
			return label().T(": read (CVE ids found in the text: " + strconv.Itoa(len(fc.CVEs)) + "; AI product extraction off).")
		}
		return label().T(": read (AI-extracted identifiers, " + plural(len(fc.CVEs), "CVE id", "CVE ids") + ", " + plural(len(fc.Products), "product", "products") + ").")
	}
	key := sha256.Sum256([]byte(u.String()))
	k := hex.EncodeToString(key[:])
	if b.o.Extractor != nil {
		if raw, ok := b.o.State.Article(k, articleCacheTTL); ok {
			var fc llm.ArticleFacts
			if json.Unmarshal(raw, &fc) == nil {
				if _, err := llm.ParseArticle(string(raw)); err == nil {
					return &fc, readNote(&fc)
				}
			}
		}
	}
	text, err := f.Fetch(ctx, u)
	if err != nil {
		var na *NotAllowedError
		if errors.As(err, &na) {
			na.Via = via
			return nil, notAllowed(na)
		}
		b.o.Log.Debug("chatbot: article fetch failed", "err", err)
		return nil, label().T(": could not read the article.")
	}
	// CVE ids found by the regex are reliable; the LLM only adds to them.
	found := extractCVEs(text, llm.MaxArticleCVEs)
	if b.o.Extractor == nil {
		fc := &llm.ArticleFacts{CVEs: found}
		return fc, readNote(fc)
	}
	facts, err := b.o.Extractor.Extract(ctx, text)
	if err != nil || facts == nil {
		b.o.Log.Debug("chatbot: article extraction failed", "err", err)
		if len(found) == 0 {
			return nil, label().T(": could not read the article.")
		}
		// the ids from the text do not depend on the AI; not cached, so the next ask tries the AI again
		return &llm.ArticleFacts{CVEs: found}, label().T(": read (CVE ids found in the text: " + strconv.Itoa(len(found)) +
			"; the AI product extraction failed, so products named in the article were not checked).")
	}
	merged := append([]string{}, found...)
	for _, c := range facts.CVEs {
		if len(merged) < llm.MaxArticleCVEs && !slices.Contains(merged, c) {
			merged = append(merged, c)
		}
	}
	facts.CVEs = merged
	if raw, err := json.Marshal(facts); err == nil {
		_ = b.o.State.PutArticle(k, raw)
	}
	return facts, readNote(facts)
}

var upstreamRe = regexp.MustCompile(`^(?:[0-9]+:)?([0-9]+(?:\.[0-9]+){0,3})(?:[-+~].*)?$`)

// upstreamCore returns the numeric version core ("1.24.0" of "1:1.24.0-2+deb12u1")
// padded to three parts, or "" if the version has another form (a letter right
// after the numbers, for example).
func upstreamCore(v string) string {
	m := upstreamRe.FindStringSubmatch(v)
	if m == nil {
		return ""
	}
	parts := strings.Split(m[1], ".")
	for len(parts) < 3 {
		parts = append(parts, "0")
	}
	if len(parts) > 3 {
		return ""
	}
	return strings.Join(parts, ".")
}

// verdict compares an installed version with what the article states. It
// never says "not affected": the result is either "possibly affected" or
// "outside the stated range/at or above the stated fix", both from the article.
//
// cmp is the version order of the host family of the installed package (nil = dpkg order, also
// when the family is unknown).
func verdict(installed string, p llm.ArticleProduct, cmp store.VersionOrder) (text string, possible bool) {
	if cmp == nil {
		cmp = store.CompareDebVersions
	}
	installed, fixed := trimV(installed), trimV(p.Fixed)
	core := upstreamCore(installed)
	if core != "" && p.Affected != "" {
		if v, err := advisory.ParseVersion(core); err == nil {
			if in, err := advisory.InRange(p.Affected, v); err == nil {
				if in {
					return "in the version range stated in the article: possibly affected", true
				}
				return "outside the version range stated in the article (the article may be incomplete)", false
			}
		}
	}
	// "latest" or "stable" are no versions: a version order would still give them a place.
	if startsWithDigit(fixed) && startsWithDigit(installed) {
		if cmp(installed, fixed) < 0 {
			return "below the fixed version stated in the article: possibly affected", true
		}
		return "at or above the fixed version stated in the article (the article may be incomplete)", false
	}
	return "cannot compare with the article: possibly affected", true
}

// trimV drops the "v" of "v1.2.3".
func trimV(v string) string {
	if len(v) > 1 && (v[0] == 'v' || v[0] == 'V') && startsWithDigit(v[1:]) {
		return v[1:]
	}
	return v
}

func startsWithDigit(v string) bool { return v != "" && v[0] >= '0' && v[0] <= '9' }

func (b *Bot) productSection(ctx context.Context, room Room, p llm.ArticleProduct) section {
	head := newLine().T("From the article (AI-extracted): ").U(p.Name, maxFieldRunes).T(", affected versions ")
	if p.Affected != "" {
		head.U(p.Affected, maxFieldRunes)
	} else {
		head.T("not stated")
	}
	head.T(", fixed in ")
	if p.Fixed != "" {
		head.U(p.Fixed, maxFieldRunes)
	} else {
		head.T("not stated")
	}
	head.T(".")
	foot := newLine().T("Details: ")
	if l := b.publicLink("/packages?q=" + url.QueryEscape(strings.ToLower(p.Name))); l != "" {
		foot.Link(l)
	} else {
		foot.T("open PatchSight and search the packages")
	}
	s := section{head: head, foot: foot}
	rows, err := b.findInstalled(ctx, room, p.Name)
	if err != nil {
		b.o.Log.Error("chatbot lookup failed", "err", err)
		s.body = append(s.body, newLine().T("The lookup failed, please try again later."))
		return s
	}
	if len(rows) == 0 {
		s.body = append(s.body, newLine().U(p.Name, maxFieldRunes).T(" is not installed on any visible host under that name (package names may differ; this is a name match only)."))
		return s
	}
	poss := 0
	var lines []*line
	slices.SortFunc(rows, func(x, y instRow) int {
		return cmp.Or(cmp.Compare(x.Host, y.Host), cmp.Compare(x.Version, y.Version))
	})
	// the version order of each host's package manager, one query for all rows
	orders, err := b.o.Store.HostVersionOrdersScoped(ctx, room.Scope, hostsOf(rows))
	if err != nil {
		b.o.Log.Error("chatbot lookup failed", "err", err)
		s.body = append(s.body, newLine().T("The lookup failed, please try again later."))
		return s
	}
	for _, r := range rows {
		var cmp store.VersionOrder
		if r.Kind == "os" { // application and container versions are not packages of the host
			cmp = orders[r.Host]
		}
		t, possible := verdict(r.Version, p, cmp)
		// An image tag or application version that is no plain dotted version (a commit hash, "3rc1") has no
		// known place in any order. Only OS packages follow the order of their package manager.
		if r.Kind != "os" && !upstreamRe.MatchString(trimV(r.Version)) {
			t, possible = "cannot compare with the article: possibly affected", true
		}
		if possible {
			poss++
		}
		v := r.Version
		if v == "" {
			v = "unknown"
		}
		lines = append(lines, newLine().T("- ").U(r.Host, maxFieldRunes).T(": ").U(v, maxFieldRunes).T(" ("+r.Kind+") - "+t+"."))
	}
	s.body = append(s.body, newLine().T("Installed on "+plural(distinctHosts(rows), "host", "hosts")+", "+strconv.Itoa(poss)+" of "+plural(len(rows), "installation", "installations")+
		" possibly affected. This is a name match from an AI-read article and may be wrong; compare the versions yourself."))
	for i, l := range lines {
		if i >= maxHostLines {
			s.body = append(s.body, newLine().T("and "+plural(len(lines)-maxHostLines, "more installation", "more installations")+"."))
			break
		}
		s.body = append(s.body, l)
	}
	return s
}
