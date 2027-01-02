package inventory

import "testing"

func TestParseDpkgOriginRepo(t *testing.T) {
	in := "#pw-v1 dpkg-origin\n@distro\tknown\n" +
		"old\t1.0\tDocker\n" + // old agents: three fields
		"new\t1.0\t._noble\t\trepo.example.org:8443/aptly/pub noble\n" +
		"lab\t1.0\tFreight\tLab_Repo\tapt.example.org/freight trixie\n" +
		"local\t1.0\tdpkg-status\t\t\n" +
		"badrepo\t1.0\tX\t\thttps://u:p@host/x\n" + // scheme and user info are not allowed
		"badlabel\t1.0\tX\tbad label\t\n" +
		"four\t1.0\tX\tlabel\n" // 4 fields
	o, err := ParseDpkgOrigin(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(o.Packages) != 4 || o.Rejected != 3 {
		t.Fatalf("packages %+v rejected %d", o.Packages, o.Rejected)
	}
	if p := o.Packages[0]; p.Origin != "Docker" || p.Label != "" || p.Repo != "" {
		t.Errorf("old row: %+v", p)
	}
	if p := o.Packages[1]; p.Origin != "._noble" || p.Repo != "repo.example.org:8443/aptly/pub noble" {
		t.Errorf("new row: %+v", p)
	}
	if p := o.Packages[2]; p.Label != "Lab_Repo" {
		t.Errorf("label row: %+v", p)
	}
}
