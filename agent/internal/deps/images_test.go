package deps

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io/fs"
	"strings"
	"testing"
	"time"
)

type entry struct {
	name, body, link string
	mode             int64
}

func tarOf(t *testing.T, es ...entry) string {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, e := range es {
		h := &tar.Header{Name: e.name, Size: int64(len(e.body)), Mode: 0o644, Typeflag: tar.TypeReg}
		if e.mode != 0 {
			h.Mode = e.mode
		}
		if e.link != "" {
			h.Typeflag, h.Linkname = tar.TypeSymlink, e.link
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	w.Close()
	return b.String()
}

func gz(s string) string {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	w.Close()
	return b.String()
}

func pkgJSON(v string) string { return `{"name":"lodash","version":"` + v + `"}` }

func TestImageLayers(t *testing.T) {
	status := "Package: bash\nStatus: install ok installed\nVersion: 5.1\n\n"
	l1 := tarOf(t,
		entry{name: "usr/lib/os-release", body: "ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"Debian 12\"\n"},
		entry{name: "etc/os-release", link: "../usr/lib/os-release"},
		entry{name: "var/lib/dpkg/status", body: status},
		entry{name: "app/node_modules/lodash/package.json", body: pkgJSON("4.17.20")},
		entry{name: "app/node_modules/gone/package.json", body: `{"name":"gone","version":"1.0.0"}`},
		entry{name: "old/node_modules/x/package.json", body: `{"name":"x","version":"1.0.0"}`},
		entry{name: "srv/composer.lock", body: `{"packages":[{"name":"a/b","version":"1.0"}]}`},
		entry{name: "usr/local/bin/php", body: "\x7fELF", mode: 0o755},
		entry{name: "usr/local/bin/node", body: "\x7fELF", mode: 0o755},
	)
	l2 := tarOf(t,
		entry{name: "app/node_modules/lodash/package.json", body: pkgJSON("4.17.21")}, // upgraded
		entry{name: "app/node_modules/.wh.gone"},
		entry{name: "old/.wh..wh..opq"},
		entry{name: "srv/composer.lock", link: "/etc/shadow"},      // out of the image: must stay inside
		entry{name: "opt/evil", link: "../../../../../etc/passwd"}, // same
		entry{name: "opt/loop", link: "loop"},
		entry{name: "usr/local/bin/.wh.node"},
	)
	archive := tarOf(t,
		entry{name: "blobs/sha256/aa", body: l1},
		entry{name: "blobs/sha256/bb", body: gz(l2)},
		entry{name: "blobs/sha256/cc", body: `{"config":{}}`},
		entry{name: "manifest.json", body: `[{"Config":"blobs/sha256/cc","RepoTags":["x"],"Layers":["blobs/sha256/aa","blobs/sha256/bb"]}]`},
	)
	m, err := unpackImage(strings.NewReader(archive), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	env := []string{"PATH=/x", "PHP_VERSION=8.1.10", "NODE_VERSION=18.0.0", "REDIS_VERSION=7.0.0"}
	for _, s := range append(scanRoot(m, "i", time.Now().Add(time.Minute)), runtimes(m, "i", env)...) {
		for _, p := range s.Packages {
			got = append(got, s.Location+" "+s.Ecosystem+" "+p.Name+"@"+p.Version)
		}
		if s.Host != nil && s.Host.OSVersion != "12" {
			t.Errorf("os-release behind a link was not read: %+v", s.Host)
		}
	}
	want := []string{"i os bash@5.1", "i: /app npm lodash@4.17.21", "i: /usr/local/bin/php Bitnami php@8.1.10"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	for _, p := range []string{"srv/composer.lock", "opt/evil", "opt/loop", "app/node_modules/gone/package.json"} {
		if _, err := fs.Stat(m, p); err == nil {
			t.Errorf("%s should not exist", p)
		}
	}
	if _, err := unpackImage(strings.NewReader("not a tar"), t.TempDir()); err == nil {
		t.Error("garbage was accepted")
	}
}
