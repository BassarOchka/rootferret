package antivirus

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"rootferret-agent/internal/checks"
)

func TestKilledScanIsReported(t *testing.T) {
	d := t.TempDir()
	s := &Scanner{Dir: d}
	if _, ok := s.Latest(); ok {
		t.Fatal("no scan yet")
	}
	old := Result{Started: time.Now().Add(-time.Hour), Finished: time.Now().Add(-time.Hour), Finding: checks.AVFinding(checks.Info, "clean", nil)}
	_ = write(filepath.Join(d, "clamav.json"), old)
	if f, ok := s.Latest(); !ok || f.Detail != "clean" {
		t.Fatal("a result from before a restart must be kept", f, ok)
	}
	End(d, "success") // finished properly: nothing to add
	if f, _ := s.Latest(); f.Detail != "clean" {
		t.Fatal(f)
	}
	s.requested = time.Now()
	_ = write(filepath.Join(d, "clamav.json"), Result{Started: time.Now(), Finding: old.Finding})
	if !s.Running() {
		t.Fatal("should be running")
	}
	End(d, "oom-kill")
	if f, ok := s.Latest(); !ok || f.Severity != checks.Warn || !strings.Contains(f.Detail, "memory") {
		t.Fatal(f, ok)
	}
	if s.Running() || s.Finished().IsZero() {
		t.Fatal("should be finished")
	}
}

func TestRequestIsRemovedFirst(t *testing.T) {
	d := t.TempDir()
	r := filepath.Join(d, "clamav.request")
	_ = os.WriteFile(r, nil, 0o600)
	if err := Scan(d, []string{"/nonexistent"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(r); err == nil {
		t.Fatal("the request file would start the service again and again")
	}
}
