package fixplan

import (
	"strings"
	"testing"

	"patchsight/internal/store"
)

func TestBuildContainerKernelPackagesAreListedButNotActedOn(t *testing.T) {
	targets := []store.ProposalTarget{
		tg("CVE-1", "linux-image-6.8.0-139-generic", "6.8.0-139.139", "6.8.0-149.149", "HIGH"),
		tg("CVE-1", "linux-headers-6.8.0-139", "6.8.0-139.139", "6.8.0-149.149", "HIGH"),
		tg("CVE-1", "linux-libc-dev", "6.8.0-139.139", "6.8.0-149.149", "HIGH"),
		tg("CVE-2", "curl", "1", "2", "LOW"),
	}
	p := BuildWith(targets, nil, Opts{Container: "lxc", Apt: apt(true, "curl", "2", "linux-libc-dev", "6.8.0-149.149")})
	// the command has only the user space packages (linux-libc-dev is not a kernel package)
	if p.Command != "apt-get update && apt-get install --only-upgrade linux-libc-dev curl" {
		t.Errorf("command %q", p.Command)
	}
	seen := 0
	for _, g := range p.Groups {
		for _, u := range g.Upgrades {
			seen++
			switch u.Pkg {
			case "linux-image-6.8.0-139-generic", "linux-headers-6.8.0-139":
				if u.Action != ActionContainerKernel || u.Clear || !strings.Contains(u.Note, "no effect in a container") || !strings.Contains(u.Note, "patch the host kernel") {
					t.Errorf("%s: %+v", u.Pkg, u)
				}
			default:
				if u.Action != ActionUpgrade || !u.Clear {
					t.Errorf("%s: %+v", u.Pkg, u)
				}
			}
		}
	}
	if seen != 4 {
		t.Errorf("a kernel package vanished from the plan: %d lines", seen)
	}
	for _, h := range p.Hints {
		if h.Disruption == DisruptReboot || strings.Contains(strings.ToLower(h.Text), "reboot required") {
			t.Errorf("reboot hint on a container: %+v", h)
		}
	}
	if len(p.Skipped) != 0 {
		t.Errorf("skipped %v", p.Skipped)
	}

	// only kernel packages: no command at all
	only := BuildWith(targets[:2], nil, Opts{Container: "docker"})
	if only.Command != "" || len(only.Hints) != 0 || len(only.Groups) != 2 {
		t.Errorf("kernel-only plan: %+v", only)
	}

	// not a container (or not known): today's plan, reboot hint included
	for _, c := range []string{""} {
		q := BuildWith(targets, nil, Opts{Container: c})
		if q.Command != "apt-get update && apt-get install --only-upgrade linux-libc-dev curl" {
			t.Errorf("command %q", q.Command)
		}
		kernel := false
		for _, h := range q.Hints {
			kernel = kernel || h.Disruption == DisruptReboot
		}
		if !kernel {
			t.Errorf("no reboot hint for a normal host: %+v", q.Hints)
		}
		for _, g := range q.Groups {
			for _, u := range g.Upgrades {
				if u.Action == ActionContainerKernel {
					t.Errorf("%+v", u)
				}
			}
		}
	}
}

// linux-tools-* ships user-space programs: on a container host it is no
// "no effect" line (same predicate as the store and the ranking).
func TestBuildContainerToolsKeepAction(t *testing.T) {
	targets := []store.ProposalTarget{
		tg("CVE-1", "linux-tools-6.8.0-139", "6.8.0-139.139", "6.8.0-149.149", "HIGH"),
		tg("CVE-1", "linux-cloud-tools-6.8.0-139", "6.8.0-139.139", "6.8.0-149.149", "HIGH"),
	}
	p := BuildWith(targets, nil, Opts{Container: "lxc", Apt: apt(true, "linux-tools-6.8.0-139", "6.8.0-149.149", "linux-cloud-tools-6.8.0-139", "6.8.0-149.149")})
	for _, g := range p.Groups {
		for _, u := range g.Upgrades {
			if u.Action == ActionContainerKernel {
				t.Errorf("%s must keep its normal action: %+v", u.Pkg, u)
			}
		}
	}
}
