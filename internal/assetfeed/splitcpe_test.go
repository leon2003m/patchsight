package assetfeed

import "testing"

func TestSplitCPEEdges(t *testing.T) {
	tests := []struct {
		in                           string
		vendor, product, ver, update string
		ok                           bool
	}{
		{"cpe:2.3:a:Apache:HTTP_Server:2.4.50:*:*:*:*:*:*:*", "apache", "http_server", "2.4.50", "*", true},
		{"  cpe:2.3:a:f5:nginx:1.0  ", "f5", "nginx", "1.0", "", true},
		{"cpe:2.3:a:f5:nginx:1.0:rc1", "f5", "nginx", "1.0", "rc1", true},
		{"cpe:2.3:a:f5:nginx", "", "", "", "", false},
		{"cpe:/a:f5:nginx", "f5", "nginx", "", "", true},
		{"cpe:/a:f5:nginx:1.2", "f5", "nginx", "1.2", "", true},
		{"cpe:/a:f5:nginx:1.2:sp1", "f5", "nginx", "1.2", "sp1", true},
		{"cpe:/a:f5", "", "", "", "", false},
		{"cpe:2.3:a:*:nginx:1.0", "", "", "", "", false},
		{"cpe:2.3:a:f5:*:1.0", "", "", "", "", false},
		{"cpe:2.3:a:-:nginx:1.0", "", "", "", "", false},
		{"cpe:2.3:a::nginx:1.0", "", "", "", "", false},
		{"cpe:2.2:a:f5:nginx:1.0", "", "", "", "", false},
		{"nginx", "", "", "", "", false},
		{"", "", "", "", "", false},
	}
	for _, tc := range tests {
		v, p, ver, u, ok := splitCPE(tc.in)
		if v != tc.vendor || p != tc.product || ver != tc.ver || u != tc.update || ok != tc.ok {
			t.Errorf("splitCPE(%q) = %q %q %q %q %v", tc.in, v, p, ver, u, ok)
		}
	}
}
