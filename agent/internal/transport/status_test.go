package transport

import "testing"

func TestProgress(t *testing.T) {
	var p Progress
	if p.Now() != nil {
		t.Fatal("nothing runs yet")
	}
	p.Begin([]string{"apps", "images"})
	p.Set("apps", "done", "")
	p.Set("images", "run", "3 of 12")
	p.Set("antivirus", "run", "") // not part of this scan
	s := p.Now()
	if len(s.Steps) != 2 || s.Steps[0].State != "done" || s.Steps[1].Detail != "3 of 12" {
		t.Fatalf("%+v", s)
	}
	p.Set("images", "done", "")
	if s.Steps[1].State != "run" {
		t.Fatal("a snapshot must not change")
	}
	p.End()
	if p.Now() != nil {
		t.Fatal("ended")
	}
}
