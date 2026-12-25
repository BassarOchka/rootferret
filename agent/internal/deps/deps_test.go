package deps

import (
	"archive/zip"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, root, p, s string) {
	t.Helper()
	f := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func zipOf(files map[string]string) string {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for n, s := range files {
		w, _ := z.Create(n)
		w.Write([]byte(s))
	}
	z.Close()
	return b.String()
}

func flat(src []Source, strip string) string {
	var out []string
	for _, s := range src {
		for _, p := range s.Packages {
			out = append(out, strings.TrimPrefix(s.Location, strip)+" "+s.Ecosystem+" "+p.Name+"@"+p.Version)
		}
	}
	return strings.Join(out, "\n")
}

func TestEcosystems(t *testing.T) {
	d := t.TempDir()
	// lockfile without installed modules; dev dependencies don't count
	write(t, d, "a/package-lock.json", `{"lockfileVersion":3,"packages":{"":{"version":"1.0.0"},"node_modules/lodash":{"version":"4.17.20"},"node_modules/x/node_modules/@s/y":{"version":"2.0.0"},"node_modules/jest":{"version":"29.0.0","dev":true},"node_modules/al":{"name":"real","version":"1.2.3"}}}`)
	write(t, d, "old/package-lock.json", `{"lockfileVersion":1,"dependencies":{"q":{"version":"1.0.0","dependencies":{"deep":{"version":"0.1.0"}}}}}`)
	// installed modules win over the lockfile
	write(t, d, "b/package-lock.json", `{"packages":{"node_modules/lodash":{"version":"0.0.1"}}}`)
	write(t, d, "b/node_modules/lodash/package.json", `{"name":"lodash","version":"4.17.21"}`)
	write(t, d, "b/node_modules/@s/z/package.json", `{"name":"@s/z","version":"3.0.0"}`)
	write(t, d, "b/node_modules/@s/z/test/package.json", `{"name":"fixture","version":"9.9.9"}`)
	write(t, d, "py/lib/python3.12/site-packages/Jinja2-2.4.1.dist-info/METADATA", "Metadata-Version: 2.1\nName: Jinja2\nVersion: 2.4.1\n\nVersion: 9\n")
	write(t, d, "php/composer.lock", `{"packages":[{"name":"symfony/http-kernel","version":"v5.4.1"}],"packages-dev":[{"name":"phpunit/phpunit","version":"9.0"}]}`)
	write(t, d, "rb/Gemfile.lock", "PATH\n  remote: .\n  specs:\n    own (1.0)\nGEM\n  remote: https://rubygems.org/\n  specs:\n    nokogiri (1.15.0-x86_64-linux)\n      racc (~> 1.4)\n    rack (2.2.3)\n\nPLATFORMS\n  ruby\n")
	write(t, d, "rs/Cargo.lock", "version = 3\n\n[[package]]\nname = \"own\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"tokio\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n")
	write(t, d, "net/app.deps.json", `{"libraries":{"app/1.0.0":{"type":"project"},"Newtonsoft.Json/12.0.1":{"type":"package"}}}`)
	inner := zipOf(map[string]string{"META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties": "#x\r\ngroupId=org.apache.logging.log4j\r\nartifactId=log4j-core\r\nversion=2.14.1\r\n"})
	write(t, d, "java/app.jar", zipOf(map[string]string{"BOOT-INF/lib/log4j-core-2.14.1.jar": inner, "META-INF/maven/com.x/app/pom.properties": "groupId=com.x\nartifactId=app\nversion=1.0\n"}))
	write(t, d, "lib/a.jar", inner)
	write(t, d, "gem/3.2.0/specifications/rack-2.2.3.gemspec", "")
	write(t, d, "gem/3.2.0/specifications/default/net-http-0.3.0.gemspec", "")
	write(t, d, "gem/3.2.0/gems/rack-2.2.3/Gemfile.lock", "GEM\n  specs:\n    fixture (1.0)\n")
	write(t, d, "bad/x.jar", "not a zip")
	write(t, d, "bad/package-lock.json", "{")
	write(t, d, ".git/composer.lock", `{"packages":[{"name":"no/no","version":"1"}]}`)

	got := flat(Host([]string{d, d + "/missing"}, time.Now().Add(time.Minute)), d)
	want := `/a/package-lock.json npm @s/y@2.0.0
/a/package-lock.json npm lodash@4.17.20
/a/package-lock.json npm real@1.2.3
/b npm @s/z@3.0.0
/b npm lodash@4.17.21
/gem/3.2.0 RubyGems net-http@0.3.0
/gem/3.2.0 RubyGems rack@2.2.3
/java/app.jar Maven com.x:app@1.0
/java/app.jar Maven org.apache.logging.log4j:log4j-core@2.14.1
/lib Maven org.apache.logging.log4j:log4j-core@2.14.1
/net/app.deps.json NuGet Newtonsoft.Json@12.0.1
/old/package-lock.json npm deep@0.1.0
/old/package-lock.json npm q@1.0.0
/php/composer.lock Packagist symfony/http-kernel@5.4.1
/py/lib/python3.12/site-packages PyPI jinja2@2.4.1
/rb/Gemfile.lock RubyGems nokogiri@1.15.0
/rb/Gemfile.lock RubyGems rack@2.2.3
/rs/Cargo.lock crates.io tokio@1.0.0`
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestContainerRoot(t *testing.T) {
	d := t.TempDir()
	write(t, d, "usr/lib/os-release", "ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"Debian 12\"\n")
	write(t, d, "var/lib/dpkg/status", "Package: libssl3\nStatus: install ok installed\nSource: openssl (3.0.11-1)\nVersion: 3.0.11-1+b1\nDescription: x\n Version: no\n\nPackage: gone\nStatus: deinstall ok config-files\nVersion: 1\n")
	write(t, d, "srv/composer.lock", `{"packages":[{"name":"a/b","version":"1.0"}]}`)
	// a hostile image tries to make the agent read host files
	secret := t.TempDir()
	write(t, secret, "composer.lock", `{"packages":[{"name":"stolen/host","version":"1.0"}]}`)
	os.MkdirAll(d+"/opt", 0o755)
	os.Symlink(secret, d+"/app")
	os.Symlink(secret+"/composer.lock", d+"/opt/composer.lock")
	os.Symlink(secret, d+"/usr/local")

	r, err := os.OpenRoot(d)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	src := scanRoot(r.FS(), "container web", time.Now().Add(time.Minute))
	got := flat(src, "")
	if got != "container web os libssl3@3.0.11-1+b1\ncontainer web: /srv/composer.lock Packagist a/b@1.0" {
		t.Fatalf("got:\n%s", got)
	}
	if p := src[0].Packages[0]; p.Source != "openssl" || p.SourceVersion != "3.0.11-1" || src[0].Host.OSID != "debian" || src[0].Host.PkgManager != "apt" {
		t.Fatalf("%+v %+v", p, src[0].Host)
	}
}

func TestIncompleteSearchIsReported(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 300; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprint(i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if s := Host([]string{dir}, time.Now().Add(-time.Second)); len(s) != 1 || s[0].Ecosystem != Incomplete {
		t.Fatalf("out of time, but got %+v", s)
	}
	if s := Host([]string{dir}, time.Now().Add(time.Minute)); len(s) != 0 {
		t.Fatalf("finished, but got %+v", s)
	}
}
