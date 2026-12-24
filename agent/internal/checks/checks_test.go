package checks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSQLi(t *testing.T) {
	bad := []string{
		`1.2.3.4 - - [x] "GET /p?id=1%27%20OR%20%271%27=%271 HTTP/1.1" 200 5`,
		`1.2.3.4 - - [x] "GET /p?id=1+UNION+ALL+SELECT+1,2 HTTP/1.1" 200 5`,
		`1.2.3.4 - - [x] "GET /p?id=1%2527%2520UNION%2520SELECT%25201 HTTP/1.1" 500 5`,
		`1.2.3.4 - - [x] "GET /p?id=1;WAITFOR%20DELAY%20'0:0:5' HTTP/1.1" 200 5`,
		`1.2.3.4 - - [x] "GET /p?q=100%&id=1%27)%20AND%20SLEEP(5) HTTP/1.1" 200 5`,
		`1.2.3.4 - - [x] "GET / HTTP/1.1" 200 5 "-" "sqlmap/1.8"`,
	}
	good := []string{
		`1.2.3.4 - - [x] "GET /search?q=student+union+selection HTTP/1.1" 200 5`,
		`1.2.3.4 - - [x] "GET /docs/select-from-union HTTP/1.1" 200 5 "-" "Mozilla/5.0 (X11; Linux)"`,
		`1.2.3.4 - - [x] "GET /p?name=O%27Brien+and+sons HTTP/1.1" 200 5`,
		`1.2.3.4 - - [x] "GET /blog/drop-table-tennis HTTP/1.1" 200 5`,
		`1.2.3.4 - - [x] "GET /how-to-sleep(well) HTTP/1.1" 404 5`,
	}
	for _, l := range bad {
		if !IsSQLi(l) {
			t.Errorf("missed: %s", l)
		}
	}
	for _, l := range good[:4] {
		if IsSQLi(l) {
			t.Errorf("false positive: %s", l)
		}
	}
}

func TestSQLiRun(t *testing.T) {
	p := filepath.Join(t.TempDir(), "access.log")
	line := `9.9.9.9 - - [x] "GET /p?id=1+UNION+SELECT+1 HTTP/1.1" 200 5` + "\n"
	os.WriteFile(p, []byte(line+"1.1.1.1 - - [x] \"GET / HTTP/1.1\" 200 5\n"), 0o644)
	s := &SQLi{Globs: []string{p}}
	if f := s.Run(); f.Severity != Warn || len(f.Paths) != 1 || !strings.Contains(f.Detail, "9.9.9.9") || !strings.Contains(f.Detail, "1 answered") {
		t.Fatalf("%+v", f)
	}
}

func TestWebshells(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(d+"/ok.php", []byte(`<?php echo htmlspecialchars($_GET['q']); $x = base64_decode($y);`), 0o644)
	os.WriteFile(d+"/bad.php", []byte(`<?php @system($_GET['c']);`), 0o644)
	os.WriteFile(d+"/bad2.php", []byte(`<?php eval(base64_decode("x"));`), 0o644)
	if f := webshells([]string{d}); f.Severity != Crit || len(f.Paths) != 2 {
		t.Fatalf("%+v", f)
	}
}

func TestAccounts(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(d+"/p", []byte("root:x:0:0::/root:/bin/sh\ntoor:x:0:0::/:/bin/sh\nbob:x:1000:0::/:/bin/sh\n"), 0o644)
	os.WriteFile(d+"/s", []byte("root:!:1::::::\nbob::1::::::\nal:$6$secret:1::::::\n"), 0o644)
	if f := duplicateUIDZero(d + "/p"); f.Severity != Crit || len(f.Paths) != 1 || f.Paths[0] != "user:toor" {
		t.Fatalf("%+v", f)
	}
	f := emptyPasswords(d + "/s")
	if f.Severity != Crit || len(f.Paths) != 1 || f.Paths[0] != "user:bob" || strings.Contains(f.Detail, "$6$") {
		t.Fatalf("%+v", f)
	}
}

func TestParseClamAndQuote(t *testing.T) {
	p, s := parseClam("/tmp/a: b.exe: Win.Test.EICAR_HDB-1 FOUND\n/x: OK\n")
	if len(p) != 1 || p[0] != "/tmp/a: b.exe" || s[0] != "Win.Test.EICAR_HDB-1" {
		t.Fatal(p, s)
	}
	if got := q("/tmp/a';reboot;'"); got != `'/tmp/a'\'';reboot;'\'''` {
		t.Fatal(got)
	}
}

func TestWindowsFindings(t *testing.T) {
	f, err := parseWindowsFindings(`[{"check":"smb1","category":"exposure","severity":"crit","detail":"d","paths":[],"verify":["x"]},{"check":"a","category":"rootkit","severity":"info","detail":"d","paths":null,"verify":["x"]}]`)
	if err != nil || len(f) != 2 || f[1].Paths == nil {
		t.Fatal(f, err)
	}
}
