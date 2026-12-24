package collect

import (
	"strings"
	"testing"
)

func TestParsers(t *testing.T) {
	d := parseDpkg("libssl3\t3.0.11-1\topenssl\t3.0.11-1\tinstalled\nold\t1\told\t1\tconfig-files\n")
	if len(d) != 1 || d[0].Source != "openssl" {
		t.Fatal(d)
	}
	r := ParseRpm("openssl-libs\t1:3.0.7-27.el9\topenssl-3.0.7-27.el9.src.rpm\ngpg-pubkey\t0:x-y\t(none)\n")
	if len(r) != 1 || r[0].Source != "openssl" || r[0].Version != "1:3.0.7-27.el9" {
		t.Fatal(r)
	}
	a := ParseApk("C:Q1\nP:libcrypto3\nV:3.3.2-r0\no:openssl\n\nP:musl\nV:1.2.5-r0\no:musl\n")
	if len(a) != 2 || a[0].Source != "openssl" {
		t.Fatal(a)
	}
	var f HostFacts
	parseOSRelease(strings.NewReader("ID=\"rocky\"\nVERSION_ID=\"9.4\"\nPRETTY_NAME=\"Rocky Linux 9.4 (Blue Onyx)\"\n"), &f)
	if f.OSID != "rocky" || f.OSVersion != "9.4" || pkgManager(f.OSID) != "rpm" {
		t.Fatal(f)
	}
	w, p, err := parseWindowsHost("\ufeff" + `{"caption":"Microsoft Windows Server 2022 Standard","build":"10.0.20348.2966","uptime":5,"packages":[{"name":"7-Zip","version":"24.0"}]}`)
	if err != nil || w.OSVersion != "10.0.20348.2966" || len(p) != 1 {
		t.Fatal(w, p, err)
	}
	n := parseProcNet("  sl\n   0: 0100007F:1F90 00000000:0000 0A 0:0 0:0 0 0 0 4242 1\n   1: 00000000:0016 00000000:0000 01 0:0 0:0 0 0 0 9 1\n")
	if len(n) != 1 || n["4242"].Addr != "127.0.0.1" || n["4242"].Port != 8080 {
		t.Fatal(n)
	}
}
