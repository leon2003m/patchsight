package store

import (
	"math/rand"
	"reflect"
	"testing"
)

// fastStats and cellHostIDs read the packed cells without maps: they agree with
// decoding the cells, filtering them and computing the stats, for random cell
// sets and random filters.
func TestFastStatsMatchesDecode(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewSource(3))
	vecs := []string{"network", "local", "unknown", ""}
	imps := []string{"code-exec", "dos", "unknown", ""}
	for i := 0; i < 400; i++ {
		cs := cellSet{}
		for c := 0; c < r.Intn(5); c++ {
			k := cellKey{loc: uint8(r.Intn(2)), tier: uint8(r.Intn(3)), sev: uint8(r.Intn(5)), kind: uint8(r.Intn(4)), rem: uint8(r.Intn(2)),
				vec: vecs[r.Intn(len(vecs))], imp: imps[r.Intn(len(imps))]}
			for h := 0; h < 1+r.Intn(40); h++ {
				if err := cs.add(k, int64(1+r.Intn(300)), int64(1+r.Intn(200))); err != nil {
					t.Fatal(err)
				}
			}
		}
		blob := encodeCells(cs)
		var pred cellPred
		switch r.Intn(4) {
		case 0:
		case 1:
			tier := uint8(r.Intn(3))
			pred = func(k *cellKey) bool { return k.tier == tier }
		case 2:
			pred = func(k *cellKey) bool { return k.loc == 1 && k.kind != 0 }
		default:
			pred = func(k *cellKey) bool { return k.sev <= 2 || k.rem == 1 }
		}
		want := cellSet{}
		ids := map[int64]bool{}
		for k, h := range cs {
			kk := k
			if pred == nil || pred(&kk) {
				want[k] = h
				for id := range h {
					ids[id] = true
				}
			}
		}
		got, err := fastStats(blob, pred)
		if err != nil {
			t.Fatal(err)
		}
		if w := want.stats(); !reflect.DeepEqual(got, w) {
			t.Fatalf("case %d: fastStats %+v, want %+v", i, got, w)
		}
		set := map[int64]bool{}
		if err := cellHostIDs(blob, pred, set); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(set, ids) && !(len(set) == 0 && len(ids) == 0) {
			t.Fatalf("case %d: host ids %v, want %v", i, set, ids)
		}
	}
	// a damaged blob is an error, not a wrong number
	blob := encodeCells(cellSet{{loc: 1}: {1: 2, 5: 3}})
	for n := 1; n < len(blob); n++ {
		if _, err := fastStats(blob[:n], nil); err == nil {
			t.Fatalf("a blob cut to %d of %d bytes was accepted", n, len(blob))
		}
	}
}
