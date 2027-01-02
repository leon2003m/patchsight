package inventory

import (
	"strings"
	"testing"
)

// The parse errors of the container and machine types name the kind of value.
func TestParseVirtErrorMessages(t *testing.T) {
	long := strings.Repeat("a", 100)
	for _, c := range []struct {
		name  string
		parse func(string) (string, error)
		in    string
		want  string
	}{
		{"container long", ParseVirtContainer, long, "inventory: container value too long"},
		{"container unknown", ParseVirtContainer, "kvm", "inventory: container value is not a known container type"},
		{"machine long", ParseVirtMachine, long, "inventory: machine value too long"},
		{"machine unknown", ParseVirtMachine, "lxc", "inventory: machine value is not a known machine type"},
	} {
		if _, err := c.parse(c.in); err == nil || err.Error() != c.want {
			t.Errorf("%s: err = %v, want %q", c.name, err, c.want)
		}
	}
	if v, err := ParseVirtMachine(" kvm\n"); err != nil || v != "kvm" {
		t.Errorf("machine kvm: %q %v", v, err)
	}
	if v, err := ParseVirtMachine("none"); err != nil || v != "none" {
		t.Errorf("machine none: %q %v", v, err)
	}
}
