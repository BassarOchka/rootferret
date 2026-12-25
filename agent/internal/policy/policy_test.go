package policy

import (
	"testing"
	"time"

	"rootferret-agent/internal/config"
)

func TestEvaluate(t *testing.T) {
	c := &config.Config{ModulesOff: map[string]bool{System: true}, WebRoots: []string{"/nonexistent"}, AppPaths: []string{t.TempDir()}, ScanInterval: time.Hour}
	p := Clean(Policy{Modules: map[string]string{Config: Off, Webshells: Auto, WebLogs: On, Apps: "nonsense", "unknown": On, System: On}, ScanHours: 6})
	st := Evaluate(p, c)
	if len(st) != len(All) {
		t.Fatalf("%d modules", len(st))
	}
	for m, want := range map[string]bool{System: false, Config: false, Webshells: false, WebLogs: true, Apps: true} {
		if Active(st, m) != want {
			t.Errorf("%s: want %v, got %+v", m, want, st)
		}
	}
	if Interval(p, c) != 6*time.Hour {
		t.Error("the policy sets the interval")
	}
	c.ScanIntervalSet = true
	if Interval(p, c) != time.Hour {
		t.Error("agent.conf wins")
	}
	if Clean(Policy{ScanHours: -5}).ScanHours != 24 || Same(p, Clean(Policy{})) || !Same(p, Clean(p)) {
		t.Error("Clean or Same")
	}
}
