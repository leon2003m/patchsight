package inventory

import "testing"

func TestParseDockerImageID(t *testing.T) {
	const imgA = "sha256:0000000000000000000000000000000000000000000000000000000000000001"
	line := "web\timg:1\t\t\trunning\t\t\t" + imgA
	r, err := ParseDocker("#pw-v1 docker\n" + line + "\nold\timg:1\t\t\trunning\n")
	if err != nil || len(r.Items) != 2 || r.Items[0].ImageID != imgA || r.Items[1].ImageID != "" || r.Rejected != 0 {
		t.Fatalf("%v %+v", err, r)
	}
	r, _ = ParseDocker("#pw-v1 docker\nweb\timg:1\t\t\trunning\t\t\tnot-an-id\n")
	if r.Rejected != 1 {
		t.Fatalf("bad image id accepted: %+v", r)
	}
}

func TestAlpineEdgeNotMatched(t *testing.T) {
	if OSFromPretty("Alpine Linux v3.20").ID != OSAlpine || OSFromPretty("Alpine Linux edge").ID != "" {
		t.Error("Alpine OS mapping")
	}
}
