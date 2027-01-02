package fixplan

import "testing"

func TestDisruption(t *testing.T) {
	for _, c := range []struct {
		pkgs []string
		want int
	}{
		{nil, DisruptNone},
		{[]string{"curl", "bash"}, DisruptNone},
		{[]string{"curl", "openssl"}, DisruptRestart},
		{[]string{"libc6"}, DisruptRestart},
		{[]string{"linux-image-6.1.0-18-amd64"}, DisruptReboot},
		{[]string{"openssl", "proxmox-kernel-6.5"}, DisruptReboot},
	} {
		if got := Disruption(c.pkgs); got != c.want {
			t.Errorf("Disruption(%v) = %d, want %d", c.pkgs, got, c.want)
		}
	}
}
