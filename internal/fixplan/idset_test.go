package fixplan

import (
	"fmt"
	"testing"
)

// idSet switches from a slice to a map at 16 entries; counts must stay exact across the switch.
func TestIDSet(t *testing.T) {
	var s idSet
	if s.len() != 0 {
		t.Fatal("empty")
	}
	for n := 1; n <= 40; n++ {
		s.add(fmt.Sprintf("CVE-%d", n))
		s.add("CVE-1") // a repeat never counts twice
		s.add(fmt.Sprintf("CVE-%d", n))
		if s.len() != n {
			t.Fatalf("after %d distinct ids: len %d (many=%v)", n, s.len(), s.many != nil)
		}
	}
	if s.many == nil || s.few != nil {
		t.Error("a big set must live in the map only")
	}
	s.add("")
	if s.len() != 41 {
		t.Errorf("the empty string is one more distinct id: %d", s.len())
	}
}
