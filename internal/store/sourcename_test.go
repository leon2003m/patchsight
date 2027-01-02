package store

import "testing"

func TestSourceName(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ origin, label, repo, want string }{
		{"Docker", "Docker_CE", "download.docker.com/linux/debian bookworm", "Docker"},
		{"._noble", "", "repo.example.org/aptly noble", "repo.example.org/aptly noble"},
		{"._noble", "", "", "._noble"},
		{"Freight", "Lab_Repo", "apt.example.org/freight trixie", "Lab_Repo"},
		{"Freight", "", "apt.example.org/freight trixie", "apt.example.org/freight trixie"},
		{"debs", "", "x.example/debs stable", "x.example/debs stable"},
		{"unlabeled", "", "x.example/r n", "x.example/r n"},
		{"unlabeled", "", "", "unlabeled"},
		{"dpkg-status", "", "", "dpkg-status"},
		{"mongodb", "", "repo.mongodb.org/apt/debian bookworm", "mongodb"},
	} {
		if got := SourceName(c.origin, c.label, c.repo); got != c.want {
			t.Errorf("SourceName(%q,%q,%q) = %q, want %q", c.origin, c.label, c.repo, got, c.want)
		}
	}
	if SourceTitle("dpkg-status") != NoArchiveTitle || SourceTitle("Docker") != "Docker" {
		t.Error("SourceTitle")
	}
}
