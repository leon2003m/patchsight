package statusapi

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"patchsight/internal/assetfeed"
	"patchsight/internal/store"
	"patchsight/internal/vuln"
)

// jpFleetSrc is a fakeSrc that also answers the act-now fleet counts.
type jpFleetSrc struct{ fakeSrc }

func (jpFleetSrc) ActNowFleetScoped(context.Context, store.Scope) (store.ActNowFleet, error) {
	return store.ActNowFleet{CVEs: 4, Images: 2}, nil
}

// jpStep is one step of the JSONPath subset the template uses.
type jpStep struct {
	kind  string // field, all, filter, first
	name  string // field name, or filter value
	field string // filter field
}

// parseJSONPath parses the subset: $, .field, [*], [?(@.f=='v')], .first(). Anything else is an error.
func parseJSONPath(p string) ([]jpStep, error) {
	if !strings.HasPrefix(p, "$") {
		return nil, fmt.Errorf("must start with $: %q", p)
	}
	var steps []jpStep
	s := p[1:]
	for s != "" {
		switch {
		case strings.HasPrefix(s, ".first()"):
			steps = append(steps, jpStep{kind: "first"})
			s = s[len(".first()"):]
		case strings.HasPrefix(s, "[*]"):
			steps = append(steps, jpStep{kind: "all"})
			s = s[3:]
		case strings.HasPrefix(s, "[?(@."):
			end := strings.Index(s, ")]")
			if end < 0 {
				return nil, fmt.Errorf("unterminated filter in %q", p)
			}
			body := s[len("[?(@."):end]
			f, v, ok := strings.Cut(body, "=='")
			if !ok || !strings.HasSuffix(v, "'") || f == "" || strings.ContainsAny(f, ".[]()'") {
				return nil, fmt.Errorf("unsupported filter %q in %q", body, p)
			}
			steps = append(steps, jpStep{kind: "filter", field: f, name: strings.TrimSuffix(v, "'")})
			s = s[end+2:]
		case s[0] == '.':
			i := 1
			for i < len(s) && (s[i] == '_' || s[i] >= 'a' && s[i] <= 'z' || s[i] >= '0' && s[i] <= '9') {
				i++
			}
			if i == 1 || (i < len(s) && s[i] != '.' && s[i] != '[') {
				return nil, fmt.Errorf("unsupported syntax at %q in %q", s, p)
			}
			steps = append(steps, jpStep{kind: "field", name: s[1:i]})
			s = s[i:]
		default:
			return nil, fmt.Errorf("unsupported syntax at %q in %q", s, p)
		}
	}
	return steps, nil
}

// evalJSONPath evaluates like Zabbix: a path with a wildcard or filter yields an array.
func evalJSONPath(doc any, steps []jpStep) (any, error) {
	cur, multi := []any{doc}, false
	for _, st := range steps {
		var next []any
		switch st.kind {
		case "field":
			for _, c := range cur {
				m, ok := c.(map[string]any)
				if !ok {
					return nil, fmt.Errorf("field %q on a non-object", st.name)
				}
				v, ok := m[st.name]
				if !ok {
					return nil, fmt.Errorf("field %q is missing", st.name)
				}
				next = append(next, v)
			}
		case "all":
			for _, c := range cur {
				a, ok := c.([]any)
				if !ok {
					return nil, fmt.Errorf("[*] on a non-array")
				}
				next = append(next, a...)
			}
			multi = true
		case "filter":
			for _, c := range cur {
				a, ok := c.([]any)
				if !ok {
					return nil, fmt.Errorf("filter on a non-array")
				}
				for _, e := range a {
					if m, ok := e.(map[string]any); ok && m[st.field] == st.name {
						next = append(next, e)
					}
				}
			}
			multi = true
		case "first":
			if !multi {
				return nil, fmt.Errorf("first() on a single value")
			}
			if len(cur) == 0 {
				return nil, fmt.Errorf("no match")
			}
			next, multi = cur[:1], false
		}
		cur = next
	}
	if multi {
		return cur, nil
	}
	if len(cur) != 1 {
		return nil, fmt.Errorf("%d results", len(cur))
	}
	return cur[0], nil
}

type tmplJSONPath struct {
	path     string
	nullable bool // the item discards null/NaN with a NOT_MATCHES_REGEX step
	item     string
}

// collectJSONPaths walks the template for every JSONPATH preprocessing step.
func collectJSONPaths(n any, item string, out *[]tmplJSONPath) {
	switch v := n.(type) {
	case map[string]any:
		if k, ok := v["key"].(string); ok {
			item = k
		}
		if pre, ok := v["preprocessing"].([]any); ok {
			null := false
			for _, st := range pre {
				if m, ok := st.(map[string]any); ok && m["type"] == "NOT_MATCHES_REGEX" {
					null = true
				}
			}
			for _, st := range pre {
				m, _ := st.(map[string]any)
				if m == nil || m["type"] != "JSONPATH" {
					continue
				}
				ps, _ := m["parameters"].([]any)
				if len(ps) != 1 {
					*out = append(*out, tmplJSONPath{path: fmt.Sprint(ps), item: item})
					continue
				}
				*out = append(*out, tmplJSONPath{path: fmt.Sprint(ps[0]), nullable: null, item: item})
			}
		}
		for _, c := range v {
			collectJSONPaths(c, item, out)
		}
	case []any:
		for _, c := range v {
			collectJSONPaths(c, item, out)
		}
	}
}

// Every JSONPath of the Zabbix template resolves against what the real handler emits for a fleet in
// which one host fills every field. A path that matches nothing is a Zabbix item that never gets data.
func TestStatusTemplateJSONPathsResolveAgainstHandlerOutput(t *testing.T) {
	raw, err := os.ReadFile("../../lab/zabbix/patchsight-status-template.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var tmpl any
	if err := yaml.Unmarshal(raw, &tmpl); err != nil {
		t.Fatal(err)
	}
	var paths []tmplJSONPath
	collectJSONPaths(tmpl, "", &paths)
	if len(paths) < 46 {
		t.Fatalf("found %d JSONPATH steps, the template has at least 46", len(paths))
	}

	ts := time.Date(2026, 11, 8, 9, 0, 0, 0, time.UTC)
	yes, two, five := true, 2, 5
	src := jpFleetSrc{fakeSrc{hs: []store.HostStatus{
		{Name: "web1", ScanState: store.ScanOK, LastScanOK: ts, Findings: &store.Severities{Critical: 2, High: 1, Medium: 3, Low: 4, Unknown: 1},
			ActNow: &two, OpenProposals: 1, AwaitingApproval: 1, VerifiedFixed7d: 3, RebootRequired: &yes, Upgradable: &five,
			CoverageState: store.StateOK, Coverage: store.Coverage{OriginState: store.StateOK, FilesState: store.StateOK, ProcsState: store.StateOK, UnmanagedFiles: 4}},
		{Name: "db1", ScanState: store.ScanNever, CoverageState: store.StateUnknown},
	}}}
	h := Handler(src, Health{
		DB: func() vuln.DBStatus { return vuln.DBStatus{Present: true, UpdatedAt: ts} },
		Refresh: func(context.Context) (store.RefreshState, error) {
			return store.RefreshState{LastOK: ts, LastAttempt: ts}, nil
		},
		MaxAge: time.Hour,
		Assets: func(context.Context, store.Scope, time.Time) (assetfeed.Counts, error) {
			return assetfeed.Counts{Affected: 1, Assess: 2, ReviewDue: 3, VersionUnknown: 4, FeedsStale: 1, Assets: 5}, nil
		},
		Crypto: func(context.Context, store.Scope) (store.CryptoFleet, store.CryptoRunInfo, error) {
			return store.CryptoFleet{Hosts: map[string]int{"HIGH": 2, "MEDIUM": 3, "LOW": 1}, UnknownTotal: 1, QVNoPQ: 7, RSAEndpoints: 9}, store.CryptoRunInfo{End: "2026-11-08T08:00:00Z"}, nil
		},
	}, fixed)
	w := do(h, "GET", "/api/v1/status")
	if w.Code != 200 {
		t.Fatalf("status %d", w.Code)
	}
	var doc any
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}

	for _, p := range paths {
		resolved := strings.ReplaceAll(p.path, "{#HOST}", "web1")
		if strings.Contains(resolved, "{") {
			t.Errorf("%s: unsubstituted macro in %q", p.item, resolved)
			continue
		}
		steps, err := parseJSONPath(resolved)
		if err != nil {
			t.Errorf("%s: %v", p.item, err)
			continue
		}
		v, err := evalJSONPath(doc, steps)
		if err != nil {
			t.Errorf("%s: %q does not resolve: %v", p.item, resolved, err)
			continue
		}
		if v == nil && !p.nullable {
			t.Errorf("%s: %q is null and the item has no null-handling step", p.item, resolved)
		}
		if p.path == "$.hosts[*]" {
			if a, _ := v.([]any); len(a) != 2 {
				t.Errorf("discovery path must list both hosts, got %v", v)
			}
		}
	}

	// a host that is not in the fixture must not resolve (the filter really filters)
	steps, _ := parseJSONPath("$.hosts[?(@.name=='nope')].scan_state.first()")
	if _, err := evalJSONPath(doc, steps); err == nil {
		t.Error("evaluator resolves a path for an unknown host")
	}
	// the subset parser fails loudly on syntax it does not know
	for _, bad := range []string{"$..name", "$.hosts[0]", "$.hosts[?(@.x>1)]", "$.a.b.last()", "$['a']"} {
		if _, err := parseJSONPath(bad); err == nil {
			t.Errorf("unsupported syntax %q accepted", bad)
		}
	}
}
