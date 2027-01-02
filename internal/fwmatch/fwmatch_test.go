package fwmatch

import "testing"

func TestGuessBIOS(t *testing.T) {
	cases := []struct {
		vendor, model string
		want          Guess
		ok            bool
	}{
		{"Dell Inc.", "PowerEdge R740", Guess{"o", "dell", "poweredge_r740_firmware", Medium}, true},
		{"HPE", "ProLiant DL380 Gen10", Guess{"o", "hpe", "proliant_dl380_gen10_firmware", Medium}, true},
		{"Hewlett Packard Enterprise", "ProLiant  DL360", Guess{"o", "hpe", "proliant_dl360_firmware", Medium}, true},
		{"Supermicro", "X11DPi-N", Guess{"o", "supermicro", "x11dpi-n_firmware", Medium}, true},
		{"Super Micro Computer, Inc.", "X11SCL-F", Guess{"o", "supermicro", "x11scl-f_firmware", Medium}, true},
		{"Acme Computing", "Box 1", Guess{}, false},             // vendor not in the table
		{"Dell Inc.", "To Be Filled By O.E.M.", Guess{}, false}, // placeholder model
		{"Dell Inc.", "", Guess{}, false},
		{"", "R740", Guess{}, false},
	}
	for _, c := range cases {
		got, ok := GuessBIOS(c.vendor, c.model)
		if ok != c.ok || got != c.want {
			t.Errorf("GuessBIOS(%q,%q) = %+v,%v; want %+v,%v", c.vendor, c.model, got, ok, c.want, c.ok)
		}
	}
}
