package store

import (
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"slices"
	"testing"
)

// cellHostsUnused lists the fields of CombinedFilter that the kept result of actCellHostsAt does not
// depend on, with the reason. A new field must be added here or to cellHostsKeyFields.
var cellHostsUnused = map[string]string{
	"statusCutoff": "only the keyed read of the table Affected here (sort affstatus) uses it",
	"Host":         "applied after the kept result, to the host names",
	"Hosts":        "applied after the kept result, to the host names",
	"Query":        "cells do not hold a search text; the caller reads the rows",
	"noPrefilter":  "chooses the read plan of a search only; the rows are the same",
	"Kernel":       "cells do not hold it; the caller looks at the groups",
	"Orphan":       "cells do not hold it; the caller looks at the groups",
	"ThirdParty":   "cells do not hold it; the caller looks at the groups",
	"InHostKernel": "cells do not hold it; the caller looks at the groups",
	"scope":        "part of the key through cellScopes",
	"CVE":          "the caller does not use the cells for one CVE",
	"Sort":         "order only",
	"Desc":         "order only",
	"Park":         "cells do not hold it; exactNoFix hands the no-fix CVEs to the caller",
	"parkCutoff":   "cells do not hold it; exactNoFix hands the no-fix CVEs to the caller",
	"cache":        "a row cache of the page request",
	"early":        "a callback of the page request",
}

// filterLeaves lists the field names of CombinedFilter with the embedded FindingFilter flattened.
func filterLeaves() []string {
	var out []string
	t := reflect.TypeOf(CombinedFilter{})
	for i := 0; i < t.NumField(); i++ {
		fl := t.Field(i)
		if fl.Anonymous && fl.Type.Kind() == reflect.Struct {
			for j := 0; j < fl.Type.NumField(); j++ {
				out = append(out, fl.Type.Field(j).Name)
			}
			continue
		}
		out = append(out, fl.Name)
	}
	return out
}

// TestCellHostsKeyCoversCellFilter fails when cellFilter starts to read a field of the filter that the
// key of the kept actCellHostsAt result does not hold, or when a new filter field has no decision.
func TestCellHostsKeyCoversCellFilter(t *testing.T) {
	t.Parallel()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "vulnagg.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	read := map[string]bool{}
	for _, d := range file.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Name.Name != "cellFilter" {
			continue
		}
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			if se, ok := n.(*ast.SelectorExpr); ok {
				if id, ok := se.X.(*ast.Ident); ok && id.Name == "f" {
					read[se.Sel.Name] = true
				}
			}
			return true
		})
	}
	if len(read) == 0 {
		t.Fatal("cellFilter not found or reads no field")
	}
	for name := range read {
		if !slices.Contains(cellHostsKeyFields, name) {
			t.Errorf("cellFilter reads f.%s, but cellHostsKey does not hold it", name)
		}
	}
	for _, name := range filterLeaves() {
		_, unused := cellHostsUnused[name]
		if in := slices.Contains(cellHostsKeyFields, name); in == unused {
			t.Errorf("field %s must be in exactly one of cellHostsKeyFields and cellHostsUnused (in key: %v)", name, in)
		}
	}
	base := cellHostsKey(CombinedFilter{}, 1, false, false)
	for _, name := range cellHostsKeyFields {
		var f CombinedFilter
		fv := reflect.ValueOf(&f).Elem().FieldByName(name)
		if !fv.IsValid() {
			t.Fatalf("field %s does not exist", name)
		}
		switch fv.Kind() {
		case reflect.String:
			fv.SetString("x")
		case reflect.Bool:
			fv.SetBool(true)
		default:
			t.Fatalf("field %s: kind %s not handled by the test", name, fv.Kind())
		}
		if cellHostsKey(f, 1, false, false) == base {
			t.Errorf("field %s does not change the key", name)
		}
	}
}
