package inventory

import "testing"

func TestParseVirtContainer(t *testing.T) {
	for _, c := range []struct {
		in, want string
		ok       bool
	}{
		{"lxc", "lxc", true}, {"lxc\n", "lxc", true}, {" docker \n", "docker", true}, {"systemd-nspawn", "systemd-nspawn", true},
		{"lxc-libvirt", "lxc-libvirt", true}, {"podman", "podman", true}, {"openvz", "openvz", true}, {"wsl", "wsl", true},
		{"none", "none", true}, {"none\n", "none", true},
		{"", "", false}, {"LXC", "", false}, {"kvm", "", false}, {"container-other", "container-other", true}, {"weird-container", "", false}, {"lxc;rm", "", false},
		{"lxc\ndocker", "", false}, {"pw-virt-container: cannot tell", "", false}, {"unknown", "", false},
		{"0", "", false}, {"1", "", false},
	} {
		got, err := ParseVirtContainer(c.in)
		if (err == nil) != c.ok || got != c.want {
			t.Errorf("%q: got %q err=%v, want %q ok=%v", c.in, got, err, c.want, c.ok)
		}
	}
	long := make([]byte, 100)
	for i := range long {
		long[i] = 'a'
	}
	if _, err := ParseVirtContainer(string(long)); err == nil {
		t.Error("a long value must be rejected")
	}
	// also through the compressed wire format
	if v, err := ParseVirtContainer(wrap(t, "lxc\n")); err != nil || v != "lxc" {
		t.Errorf("compressed: %q %v", v, err)
	}
}

func FuzzParseVirtContainer(f *testing.F) {
	f.Add("lxc")
	f.Add("none\n")
	f.Fuzz(func(t *testing.T, s string) {
		v, err := ParseVirtContainer(s)
		if err != nil {
			if v != "" {
				t.Fatalf("value %q with error", v)
			}
			return
		}
		if v != VirtNone {
			found := false
			for _, c := range ContainerTypes {
				found = found || c == v
			}
			if !found {
				t.Fatalf("accepted %q", v)
			}
		}
	})
}

func TestParseVirtMachine(t *testing.T) {
	for _, c := range []struct {
		in, want string
		ok       bool
	}{
		{"kvm", "kvm", true}, {"kvm\n", "kvm", true}, {" vmware \n", "vmware", true}, {"microsoft", "microsoft", true},
		{"qemu", "qemu", true}, {"xen", "xen", true}, {"vm-other", "vm-other", true}, {"amazon", "amazon", true},
		{"none", "none", true}, {"none\n", "none", true},
		{"", "", false}, {"KVM", "", false}, {"lxc", "", false}, {"docker", "", false}, {"weird-hv", "", false}, {"kvm;rm", "", false},
		{"kvm\nvmware", "", false}, {"pw-virt-machine: cannot tell", "", false}, {"unknown", "", false}, {"0", "", false},
	} {
		got, err := ParseVirtMachine(c.in)
		if (err == nil) != c.ok || got != c.want {
			t.Errorf("%q: got %q err=%v, want %q ok=%v", c.in, got, err, c.want, c.ok)
		}
	}
	long := make([]byte, 100)
	for i := range long {
		long[i] = 'a'
	}
	if _, err := ParseVirtMachine(string(long)); err == nil {
		t.Error("a long value must be rejected")
	}
	if v, err := ParseVirtMachine(wrap(t, "kvm\n")); err != nil || v != "kvm" {
		t.Errorf("compressed: %q %v", v, err)
	}
}

func FuzzParseVirtMachine(f *testing.F) {
	f.Add("kvm")
	f.Add("none\n")
	f.Fuzz(func(t *testing.T, s string) {
		v, err := ParseVirtMachine(s)
		if err != nil {
			if v != "" {
				t.Fatalf("value %q with error", v)
			}
			return
		}
		if v != VirtNone {
			found := false
			for _, c := range MachineTypes {
				found = found || c == v
			}
			if !found {
				t.Fatalf("accepted %q", v)
			}
		}
	})
}
