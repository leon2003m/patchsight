package assetfeed

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode"

	"patchsight/internal/exploit"
)

// CSAFMatch is what one CSAF document says about one asset key: the CVE, the
// highest CVSS score of the vulnerability (-1 = none) and the affected version
// ranges of the matching product (empty = the document gives no version data).
// Key is "cpe:<vendor>:<product>" or "pid:<product id>".
type CSAFMatch struct {
	Key    string  `json:"k"`
	CVE    string  `json:"c"`
	CVSS   float64 `json:"s"`
	Ranges []Range `json:"r,omitempty"`
	DocID  string  `json:"d,omitempty"`
}

const (
	maxBranchDepth = 40
	maxProducts    = 200_000
	maxMatchesDoc  = 5_000
)

type csafProduct struct {
	ID     string `json:"product_id"`
	Name   string `json:"name"`
	Helper *struct {
		CPE string `json:"cpe"`
	} `json:"product_identification_helper"`
}

type csafBranch struct {
	Category string       `json:"category"`
	Name     string       `json:"name"`
	Branches []csafBranch `json:"branches"`
	Product  *csafProduct `json:"product"`
}

type csafFile struct {
	Document struct {
		CSAFVersion string `json:"csaf_version"`
		Tracking    struct {
			ID string `json:"id"`
		} `json:"tracking"`
	} `json:"document"`
	ProductTree struct {
		Branches         []csafBranch  `json:"branches"`
		FullProductNames []csafProduct `json:"full_product_names"`
		Relationships    []struct {
			ProductRef      string      `json:"product_reference"`
			RelatesTo       string      `json:"relates_to_product_reference"`
			FullProductName csafProduct `json:"full_product_name"`
		} `json:"relationships"`
	} `json:"product_tree"`
	Vulnerabilities []struct {
		CVE           string `json:"cve"`
		ProductStatus struct {
			KnownAffected      []string `json:"known_affected"`
			FirstAffected      []string `json:"first_affected"`
			LastAffected       []string `json:"last_affected"`
			UnderInvestigation []string `json:"under_investigation"`
		} `json:"product_status"`
		Scores []struct {
			V3 *struct {
				Base *float64 `json:"baseScore"`
			} `json:"cvss_v3"`
			V2 *struct {
				Base *float64 `json:"baseScore"`
			} `json:"cvss_v2"`
		} `json:"scores"`
	} `json:"vulnerabilities"`
}

// prodInfo is a product of the product tree with the version data found in its
// branch path or in its CPE.
type prodInfo struct {
	id, cpeKey     string
	exact, rng     string // from product_version / product_version_range branches
	cpeVer, cpeUpd string
}

// ranges returns the version range of the product; ok is false when neither the
// branch path nor the CPE says anything about the version.
func (p prodInfo) ranges() (Range, bool) {
	switch {
	case p.rng != "":
		return parseRangeName(p.rng), true
	case p.exact != "":
		return Range{Exact: p.exact}, true
	case p.cpeVer != "" && p.cpeVer != "*" && p.cpeVer != "-":
		upd := p.cpeUpd
		if upd == "*" || upd == "-" {
			upd = ""
		}
		return Range{Exact: p.cpeVer, Update: upd}, true
	}
	return Range{}, false
}

// parseCSAFDoc reduces one CSAF 2.0 document to the matches for the given asset
// keys. Everything in the document is untrusted: only CVE ids, scores, product
// ids used as keys and version strings are kept. A document that is not valid
// CSAF 2.0 is an error: it must not read as "affects nothing".
func parseCSAFDoc(data []byte, keys map[string]bool) ([]CSAFMatch, error) {
	var f csafFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("csaf document: %w", err)
	}
	if f.Document.CSAFVersion != "2.0" {
		return nil, errors.New("csaf document: not CSAF 2.0")
	}
	docID := oneLineCap(f.Document.Tracking.ID, 80)
	prods := map[string]prodInfo{}
	var order []string
	add := func(p csafProduct, ctx prodInfo) error {
		if p.ID == "" {
			return nil
		}
		if len(prods) >= maxProducts {
			return errors.New("csaf document: too many products")
		}
		ctx.id = p.ID
		if p.Helper != nil {
			if v, pr, ver, upd, ok := splitCPE(p.Helper.CPE); ok {
				ctx.cpeKey = "cpe:" + v + ":" + pr
				ctx.cpeVer, ctx.cpeUpd = ver, upd
			}
		}
		if _, dup := prods[p.ID]; !dup {
			order = append(order, p.ID)
		}
		prods[p.ID] = ctx
		return nil
	}
	var walk func(bs []csafBranch, ctx prodInfo, depth int) error
	walk = func(bs []csafBranch, ctx prodInfo, depth int) error {
		if depth > maxBranchDepth {
			return errors.New("csaf document: product tree too deep")
		}
		for _, b := range bs {
			c := ctx
			switch b.Category {
			case "product_version":
				c.exact = b.Name
			case "product_version_range":
				c.rng = b.Name
			}
			if b.Product != nil {
				if err := add(*b.Product, c); err != nil {
					return err
				}
			}
			if err := walk(b.Branches, c, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(f.ProductTree.Branches, prodInfo{}, 0); err != nil {
		return nil, err
	}
	for _, p := range f.ProductTree.FullProductNames {
		if err := add(p, prodInfo{}); err != nil {
			return nil, err
		}
	}
	// A relationship product ("A installed on B") stands for A: its id in a
	// status list means A is affected.
	alias := map[string][]string{} // product id -> ids of relationship products that refer to it
	for _, rel := range f.ProductTree.Relationships {
		if err := add(rel.FullProductName, prodInfo{}); err != nil {
			return nil, err
		}
		if rel.FullProductName.ID != "" && rel.ProductRef != "" {
			alias[rel.ProductRef] = append(alias[rel.ProductRef], rel.FullProductName.ID)
		}
	}
	// Products that mean one of our assets, with the keys they match.
	type hit struct {
		id   string
		keys []string
	}
	var hits []hit
	for _, id := range order {
		p := prods[id]
		var ks []string
		if p.cpeKey != "" && keys[p.cpeKey] {
			ks = append(ks, p.cpeKey)
		}
		if keys["pid:"+id] {
			ks = append(ks, "pid:"+id)
		}
		if len(ks) > 0 {
			hits = append(hits, hit{id, ks})
		}
	}
	if len(hits) == 0 {
		return nil, nil
	}
	type acc struct {
		cvss        float64
		ranges      []Range
		unversioned bool
	}
	got := map[string]*acc{}
	var accOrder []string
	// Index: product id (the hit's own or a relationship alias) -> hits. A
	// vulnerability then only visits the hits named in its status lists, not
	// every matching product (products x vulnerabilities would be unbounded work).
	hitsOf := map[string][]int{}
	for i, h := range hits {
		hitsOf[h.id] = append(hitsOf[h.id], i)
		for _, a := range alias[h.id] {
			hitsOf[a] = append(hitsOf[a], i)
		}
	}
	for _, v := range f.Vulnerabilities {
		if !exploit.ValidCVE(v.CVE) {
			continue
		}
		affected := map[string]bool{}
		for _, l := range [][]string{v.ProductStatus.KnownAffected, v.ProductStatus.FirstAffected, v.ProductStatus.LastAffected} {
			for _, id := range l {
				affected[id] = true
			}
		}
		investigating := map[string]bool{}
		for _, id := range v.ProductStatus.UnderInvestigation {
			investigating[id] = true
		}
		cvss := -1.0
		for _, sc := range v.Scores {
			for _, b := range []*float64{baseOf(sc.V3), baseOf(sc.V2)} {
				if b != nil && *b >= 0 && *b <= 10 && *b > cvss {
					cvss = *b
				}
			}
		}
		touched := map[int]bool{}
		for _, l := range [][]string{v.ProductStatus.KnownAffected, v.ProductStatus.FirstAffected, v.ProductStatus.LastAffected, v.ProductStatus.UnderInvestigation} {
			for _, id := range l {
				for _, hi := range hitsOf[id] {
					touched[hi] = true
				}
			}
		}
		hitIdx := make([]int, 0, len(touched))
		for hi := range touched {
			hitIdx = append(hitIdx, hi)
		}
		sort.Ints(hitIdx)
		for _, hi := range hitIdx {
			h := hits[hi]
			ids := append([]string{h.id}, alias[h.id]...)
			var rgs []Range
			unversioned, any := false, false
			for _, id := range ids {
				if !affected[id] && !investigating[id] {
					continue
				}
				any = true
				if !affected[id] {
					continue // under investigation: listed, but no range from it
				}
				r, ok := prods[id].ranges()
				if !ok {
					r, ok = prods[h.id].ranges() // a relationship product takes the version of its product
				}
				if ok {
					rgs = append(rgs, r)
				} else {
					unversioned = true
				}
			}
			if !any {
				continue
			}
			for _, k := range h.keys {
				ak := k + "\x00" + v.CVE
				a, ok := got[ak]
				if !ok {
					a = &acc{cvss: -1}
					got[ak] = a
					accOrder = append(accOrder, ak)
				}
				a.cvss = max(a.cvss, cvss)
				a.ranges = append(a.ranges, rgs...)
				a.unversioned = a.unversioned || unversioned
			}
		}
	}
	sort.Strings(accOrder)
	var out []CSAFMatch
	for _, ak := range accOrder {
		a := got[ak]
		key, cve, _ := strings.Cut(ak, "\x00")
		rs := a.ranges
		if a.unversioned && len(rs) > 0 {
			rs = append(rs, Range{Bad: true}) // an affected product without version data: cannot decide
		}
		out = append(out, CSAFMatch{Key: key, CVE: cve, CVSS: a.cvss, Ranges: rs, DocID: docID})
		if len(out) > maxMatchesDoc {
			return nil, errors.New("csaf document: too many matches")
		}
	}
	return out, nil
}

func baseOf(s *struct {
	Base *float64 `json:"baseScore"`
}) *float64 {
	if s == nil {
		return nil
	}
	return s.Base
}

// splitCPE reads a CPE 2.3 formatted string or a 2.2 URI and returns lower-case
// vendor, product, version and update.
func splitCPE(s string) (vendor, product, version, update string, ok bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	p := strings.Split(s, ":")
	switch {
	case len(p) >= 6 && p[0] == "cpe" && p[1] == "2.3":
		vendor, product, version, update = p[3], p[4], p[5], ""
		if len(p) > 6 {
			update = p[6]
		}
	case len(p) >= 4 && p[0] == "cpe" && strings.HasPrefix(p[1], "/"):
		vendor, product = p[2], p[3]
		if len(p) > 4 {
			version = p[4]
		}
		if len(p) > 5 {
			update = p[5]
		}
	default:
		return "", "", "", "", false
	}
	if vendor == "" || product == "" || vendor == "*" || product == "*" || vendor == "-" || product == "-" {
		return "", "", "", "", false
	}
	return vendor, product, version, update, true
}

// parseRangeName reads the name of a product_version_range branch: comparator
// forms such as "<2.5.0", ">=1.0 <2.0" or "vers:semver/>=1.0|<2.0". Anything
// else is a Bad range, which the matcher turns into "assess".
func parseRangeName(name string) Range {
	bad := Range{Bad: true}
	s := strings.TrimSpace(name)
	if strings.HasPrefix(s, "vers:") {
		i := strings.Index(s, "/")
		if i < 0 {
			return bad
		}
		s = s[i+1:]
	}
	toks := strings.FieldsFunc(s, func(r rune) bool { return r == '|' || r == ',' || unicode.IsSpace(r) })
	if len(toks) == 0 || len(toks) > 2 {
		return bad
	}
	var rg Range
	for _, t := range toks {
		var op string
		for _, o := range []string{"<=", ">=", "<", ">", "="} {
			if strings.HasPrefix(t, o) {
				op = o
				break
			}
		}
		ver := strings.TrimPrefix(t, op)
		if op == "" || ver == "" || len(ver) > maxVersionBytes || !printable(ver) {
			return bad
		}
		set := func(dst *string) bool {
			if *dst != "" {
				return false
			}
			*dst = ver
			return true
		}
		ok := false
		switch op {
		case "<":
			ok = set(&rg.EndExcl)
		case "<=":
			ok = set(&rg.EndIncl)
		case ">":
			ok = set(&rg.StartExcl)
		case ">=":
			ok = set(&rg.StartIncl)
		case "=":
			ok = len(toks) == 1 && set(&rg.Exact)
		}
		if !ok {
			return bad
		}
	}
	return rg
}
