package config

import "testing"

func TestLoadParkNoFixDays(t *testing.T) {
	const base = "kill_switch_path = \"/k\"\n"
	for _, tc := range []struct {
		name, in string
		want     int
	}{
		{"default", "", 30},
		{"explicit", "[trivy]\npark_no_fix_days = 45\n", 45},
		{"off", "[trivy]\npark_no_fix_days = 0\n", 0},
		{"max", "[trivy]\npark_no_fix_days = 3650\n", 3650},
	} {
		c, err := Load(write(t, base+tc.in))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := c.Trivy.ParkDays(); got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, got, tc.want)
		}
	}
	for _, in := range []string{"[trivy]\npark_no_fix_days = -1\n", "[trivy]\npark_no_fix_days = 3651\n"} {
		if _, err := Load(write(t, base+in)); err == nil {
			t.Errorf("%q: want an error", in)
		}
	}
}
