package semaphore

import "testing"

func TestTaskURLUsesTemplateID(t *testing.T) {
	c := &Client{cfg: Config{BaseURL: "https://sem.example.invalid/", ProjectID: 3,
		Templates: map[string]Template{"os_update": {TemplateID: 7}, "other": {}}}}
	if got := c.TaskURL("os_update", 42); got != "https://sem.example.invalid/project/3/templates/7?t=42" {
		t.Errorf("TaskURL = %q", got)
	}
	for _, tc := range []struct {
		tmpl string
		id   int
	}{{"other", 42}, {"missing", 42}, {"os_update", 0}} {
		if got := c.TaskURL(tc.tmpl, tc.id); got != "" {
			t.Errorf("TaskURL(%q, %d) = %q, want empty", tc.tmpl, tc.id, got)
		}
	}
}
