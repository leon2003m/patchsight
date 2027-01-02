package store

import (
	"fmt"
	"testing"
)

// TestDVMemoEvictionKeepsUsedEntries: a read whose key is new for every request fills the kept results; when they are full, the
// entries that were used longest ago go, and an entry that keeps hitting stays (it was all cleared before).
func TestDVMemoEvictionKeepsUsedEntries(t *testing.T) {
	if !runInOwnProcess(t) { // changes package-level switches or hooks: runs in its own process
		return
	}
	defer func(n int) { dvMemoMax = n }(dvMemoMax)
	dvMemoMax = 16
	h := &rowColsHolder{}
	h.storeDV("hot", dvEntry{val: 1})
	for i := 0; i < 200; i++ {
		if _, ok := h.getDV("hot"); !ok {
			t.Fatalf("the entry that hits was dropped at step %d", i)
		}
		h.storeDV(fmt.Sprintf("once-%d", i), dvEntry{val: i})
	}
	if n := len(h.dvm); n > dvMemoMax {
		t.Fatalf("%d entries kept, the limit is %d", n, dvMemoMax)
	}
}
