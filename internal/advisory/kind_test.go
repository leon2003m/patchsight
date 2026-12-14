package advisory

import "testing"

func TestClassifyUpdate(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, inst, latest string
		fixed              []string
		want               UpdateKind
	}{
		{"patch only", "10.0.11", "10.0.12", nil, KindBugfix},
		{"minor up", "10.0.11", "10.1.0", nil, KindFeature},
		{"major up", "10.4.2", "11.0.0", nil, KindFeature},
		{"v prefix", "v1.2.3", "v1.3.0", nil, KindFeature},
		{"v prefix mixed", "1.2.3", "v1.2.4", nil, KindBugfix},
		{"two parts minor", "2.4", "2.5", nil, KindFeature},
		{"two parts to three", "2.4", "2.4.1", nil, KindBugfix},
		{"one part", "5", "6", nil, KindFeature},
		{"four parts patch", "1.2.3.4", "1.2.3.5", nil, KindBugfix},
		{"four parts minor", "1.2.3.4", "1.3.0.0", nil, KindFeature},
		{"calendar month", "2024.10", "2024.11", nil, KindFeature},
		{"calendar year", "2024.12", "2025.1", nil, KindFeature},
		{"calendar patch", "2024.10.1", "2024.10.2", nil, KindBugfix},
		{"up to date", "1.2.3", "1.2.3", nil, KindNone},
		{"ahead", "1.3.0", "1.2.9", nil, KindNone},
		{"equal with zero padding", "1.2", "1.2.0", nil, KindNone},
		{"pre-release of latest", "2.0.0-rc1", "2.0.0", nil, KindNone},
		{"pre-release of older branch", "1.9.0-rc1", "2.0.0", nil, KindFeature},
		{"latest is pre-release", "1.0.0", "1.1.0-rc1", nil, KindNone},
		{"installed unknown", "unknown", "1.2.3", nil, KindNone},
		{"installed empty", "", "1.2.3", nil, KindNone},
		{"packaging suffix", "2.4.6-p3", "2.4.7", nil, KindNone},
		{"latest junk", "1.2.3", "nightly", nil, KindNone},
		{"security beats bug-fix", "10.0.11", "10.0.13", []string{"10.0.12"}, KindSecurity},
		{"security beats feature", "10.0.11", "10.2.0", []string{"10.0.12"}, KindSecurity},
		{"fix is the latest", "1.2.3", "1.2.4", []string{"1.2.4"}, KindSecurity},
		{"fix already installed", "1.2.4", "1.3.0", []string{"1.2.4"}, KindFeature},
		{"fix above latest", "1.2.3", "1.2.4", []string{"1.3.0"}, KindBugfix},
		{"fix unreadable", "1.2.3", "1.2.4", []string{"junk", ""}, KindBugfix},
		{"fix older than installed", "1.2.3", "1.2.5", []string{"1.0.1"}, KindBugfix},
		{"no update with fix list", "1.2.3", "1.2.3", []string{"1.2.3"}, KindNone},
	}
	for _, tc := range tests {
		if got := ClassifyUpdate(tc.inst, tc.latest, tc.fixed); got != tc.want {
			t.Errorf("%s: ClassifyUpdate(%q, %q, %v) = %q, want %q", tc.name, tc.inst, tc.latest, tc.fixed, got, tc.want)
		}
	}
}

func TestUpdateKindNotable(t *testing.T) {
	t.Parallel()
	for k, want := range map[UpdateKind]bool{KindSecurity: true, KindFeature: true, KindBugfix: false, KindNone: false} {
		if k.Notable() != want {
			t.Errorf("%q.Notable() = %v", k, !want)
		}
	}
}
