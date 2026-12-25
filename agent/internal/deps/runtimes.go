package deps

import (
	"io/fs"
	"regexp"
	"strings"

	"rootferret-agent/internal/collect"
)

// Official images build PHP, Node.js and others from source, so no package
// manager knows them. These images state the version in their environment. The
// program must also be there: a later build stage may have left it behind.
var runtimeList = []struct{ env, name, file string }{ // names as in Bitnami's vulnerability data
	{"PHP_VERSION", "php", "usr/local/bin/php"},
	{"NODE_VERSION", "node", "usr/local/bin/node"},
	{"PYTHON_VERSION", "python", "usr/local/bin/python3"},
	{"RUBY_VERSION", "ruby", "usr/local/bin/ruby"},
	{"REDIS_VERSION", "redis", "usr/local/bin/redis-server"},
	{"HTTPD_VERSION", "apache", "usr/local/apache2/bin/httpd"},
	{"MEMCACHED_VERSION", "memcached", "usr/local/bin/memcached"},
	{"TOMCAT_VERSION", "tomcat", "usr/local/tomcat/bin/catalina.sh"},
}

var runtimeFiles = func() map[string]bool {
	m := map[string]bool{"usr/local/sbin/php-fpm": true, "usr/local/bin/redis-server": true}
	for _, r := range runtimeList {
		m[r.file] = true
	}
	return m
}()

var plainVersion = regexp.MustCompile(`^v?(\d+\.\d+(\.\d+)?)$`)

func runtimes(fsys fs.FS, label string, env []string) []Source {
	var out []Source
	for _, r := range runtimeList {
		for _, e := range env {
			v, ok := strings.CutPrefix(e, r.env+"=")
			m := plainVersion.FindStringSubmatch(v)
			if !ok || m == nil {
				continue
			}
			file := r.file
			if _, err := fs.Stat(fsys, file); err != nil {
				if r.name != "php" {
					break
				}
				file = "usr/local/sbin/php-fpm"
				if _, err := fs.Stat(fsys, file); err != nil {
					break
				}
			}
			out = append(out, Source{Location: label + ": /" + file, Ecosystem: "Bitnami", Packages: []collect.Package{{Name: r.name, Version: m[1]}}})
			break
		}
	}
	return out
}
