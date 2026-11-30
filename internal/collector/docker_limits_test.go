package collector

import (
	"slices"
	"testing"
	"time"
)

// An unreadable container line is a container that is never scanned: the docker item is incomplete.
func TestDockerRejectedLineMarksTheItem(t *testing.T) {
	e := newStaleEnv(t)
	e.src.values["1-"+KeyDocker] = "#pw-v1 docker\napp\tregistry:5000/app:1\t\t\trunning\nBad Name\timg\t\t\trunning\n"
	h, s := e.run()
	if !slices.Equal(h.TruncatedItems, []string{KeyDocker}) || h.Containers != 1 || s.CoverageState != "unknown" {
		t.Errorf("%+v %v", h.TruncatedItems, s.CoverageState)
	}
	e.src.values["1-"+KeyDocker] = "#pw-v1 docker\napp\tregistry:5000/app:1\t\t\trunning\n"
	if h, s := e.run(); len(h.TruncatedItems) != 0 || s.CoverageState != "ok" {
		t.Errorf("recovered: %+v %v", h.TruncatedItems, s.CoverageState)
	}
}

// An unmanaged-files list cut at the agent's cap is shown but not fully covered.
func TestUnmanagedFilesCutMarksTheItem(t *testing.T) {
	e := newStaleEnv(t)
	e.src.values["1-"+KeyUnmanagedFiles] = "#pw-v1 unmanaged-files\n/opt/a\n@truncated\n"
	h, s := e.run()
	if !slices.Equal(h.TruncatedItems, []string{KeyUnmanagedFiles}) || s.CoverageState != "unknown" {
		t.Errorf("%+v %v", h.TruncatedItems, s.CoverageState)
	}
}

// An unreadable lang row is a package that is never matched: the lang item is incomplete.
func TestLangRejectedRowMarksTheItem(t *testing.T) {
	e := newStaleEnv(t)
	e.src.values["1-"+KeyLang] = "#pw-v1 lang\n@generated\t" + e.now.Format(time.RFC3339) + "\n@truncated\t0\n" +
		"pypi\trequests\t2.25.1\t/usr/lib/python3/dist-packages\t1\npypi\tBad Name!\t1\t/usr/lib/python3/dist-packages\t1\n"
	h, s := e.run()
	if !slices.Equal(h.TruncatedItems, []string{KeyLang}) || s.CoverageState != "unknown" {
		t.Errorf("%+v %v", h.TruncatedItems, s.CoverageState)
	}
}

// A cut unmanaged-procs list is shown but not fully covered.
func TestUnmanagedProcsCutMarksTheItem(t *testing.T) {
	e := newStaleEnv(t)
	e.src.values["1-"+KeyUnmanagedProcs] = "#pw-v1 unmanaged-procs\n/usr/bin/x\n@truncated\n"
	h, s := e.run()
	if !slices.Equal(h.TruncatedItems, []string{KeyUnmanagedProcs}) || s.CoverageState != "unknown" {
		t.Errorf("%+v %v", h.TruncatedItems, s.CoverageState)
	}
}
