package inventory

import (
	"strings"
	"testing"
)

func TestCleanComposePathEdges(t *testing.T) {
	long := "/" + strings.Repeat("a", MaxComposePathBytes-1)
	tests := []struct{ in, want string }{
		{"", ""},
		{"/", "/"},
		{"/srv/app/docker-compose.yml", "/srv/app/docker-compose.yml"},
		{"relative/x", ""},
		{"/srv/../etc", ""},
		{"/srv/..", ""},
		{"/srv/..x/y", "/srv/..x/y"},
		{"/a\\b", ""},
		{"/a\nb", ""},
		{"/a\x00b", ""},
		{"/a\tb", ""},
		{"/a\xffb", ""},
		{"/aäb", "/aäb"},
		{long, long},
		{long + "a", ""},
	}
	for _, tc := range tests {
		if got := CleanComposePath(tc.in); got != tc.want {
			t.Errorf("CleanComposePath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestCleanComposeFilesEdges(t *testing.T) {
	tests := []struct{ in, want string }{
		{"", ""},
		{"/a.yml", "/a.yml"},
		{"/a.yml,/b.yml", "/a.yml,/b.yml"},
		{"/a.yml,", ""},
		{",/a.yml", ""},
		{"/a.yml,,/b.yml", ""},
		{"/a.yml,b.yml", ""},
		{"/a.yml,/../b.yml", ""},
		{"/a.yml, /b.yml", ""},
		{strings.Repeat("/a,", MaxComposeFilesBytes/3) + "/aaaa", ""},
	}
	for _, tc := range tests {
		if got := CleanComposeFiles(tc.in); got != tc.want {
			t.Errorf("CleanComposeFiles(%.40q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
