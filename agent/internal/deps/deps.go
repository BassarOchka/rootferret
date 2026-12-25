// Package deps finds software that the OS package manager doesn't know about:
// application dependencies and everything inside running containers. It only
// reads files; nothing is executed inside an application or a container.
package deps

import (
	"io/fs"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"rootferret-agent/internal/collect"
)

// Source is one place where packages were found.
type Source struct {
	Location  string             `json:"location"` // "/srv/shop/package-lock.json", "container web: /app/server"
	Ecosystem string             `json:"ecosystem"`
	Host      *collect.HostFacts `json:"host,omitempty"` // set for the OS packages of a container
	Packages  []collect.Package  `json:"packages"`
	Note      string             `json:"note,omitempty"`
}

const (
	maxEntries  = 400000
	maxSources  = 500
	maxPackages = 20000
	maxFile     = 64 << 20
)

// Caches and version control: present on disk, not in use by any application.
var skipDirs = map[string]bool{
	".git": true, ".cache": true, ".npm": true, ".cargo": true, ".rustup": true, ".m2": true, ".gradle": true,
	".pnpm-store": true, ".yarn": true, ".Trash": true, "$RECYCLE.BIN": true,
}

type finder struct {
	prefix   string
	deadline time.Time
	entries  int
	found    map[string]*Source
	cut      bool // a limit was reached
}

func newFinder(prefix string, deadline time.Time) *finder {
	return &finder{prefix: prefix, deadline: deadline, found: map[string]*Source{}}
}

func (f *finder) add(loc, eco, name, version string) {
	name, version = strings.TrimSpace(name), strings.TrimSpace(version)
	if name == "" || version == "" || len(name) > 300 || len(version) > 150 {
		return
	}
	k := loc + "|" + eco
	s := f.found[k]
	if s == nil {
		if len(f.found) >= maxSources {
			f.cut = true
			return
		}
		s = &Source{Location: f.prefix + loc, Ecosystem: eco}
		f.found[k] = s
	}
	if len(s.Packages) < maxPackages {
		s.Packages = append(s.Packages, collect.Package{Name: name, Version: version})
	}
}

func (f *finder) sources() []Source {
	var out []Source
	for _, s := range f.found {
		seen := map[string]bool{}
		uniq := s.Packages[:0]
		for _, p := range s.Packages {
			if k := p.Name + "@" + p.Version; !seen[k] {
				seen[k] = true
				uniq = append(uniq, p)
			}
		}
		s.Packages = uniq
		sort.Slice(uniq, func(i, j int) bool { return uniq[i].Name+"@"+uniq[i].Version < uniq[j].Name+"@"+uniq[j].Version })
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Location+out[i].Ecosystem < out[j].Location+out[j].Ecosystem
	})
	if f.cut {
		where := strings.TrimSuffix(f.prefix, ": ")
		if where == "" {
			where = "applications on this server"
		}
		out = append(out, incomplete(where, "only a part was searched: the limit of 20 minutes, 400,000 files or 500 places was reached"))
	}
	return out
}

// Incomplete marks an entry that says what could not be searched.
const Incomplete = "incomplete"

func incomplete(where, note string) Source {
	return Source{Location: where, Ecosystem: Incomplete, Packages: []collect.Package{}, Note: note}
}

func isDir(fsys fs.FS, p string) bool {
	st, err := fs.Stat(fsys, p)
	return err == nil && st.IsDir()
}

// walk searches root (slash-separated, relative to fsys). show turns a path
// inside fsys into the one a person sees.
func (f *finder) walk(fsys fs.FS, root string, show func(string) string) {
	_ = fs.WalkDir(fsys, root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if f.entries++; f.entries > maxEntries || (f.entries%256 == 0 && time.Now().After(f.deadline)) {
			f.cut = true
			return fs.SkipAll
		}
		name := d.Name()
		if d.IsDir() {
			switch {
			case skipDirs[name] || strings.HasPrefix(name, ".Trash-") || strings.HasSuffix(p, ".local/share/Trash") || strings.HasSuffix(p, "go/pkg") || strings.HasSuffix(p, "src/cmd") || strings.HasSuffix(p, "pkg/tool"):
				return fs.SkipDir // module cache and the Go toolchain's own sources
			case name == "gems" && isDir(fsys, path.Join(path.Dir(p), "specifications")):
				f.gems(fsys, path.Join(path.Dir(p), "specifications"), show(path.Dir(p)))
				return fs.SkipDir
			case name == "node_modules":
				f.nodeModules(fsys, p, show(path.Dir(p)))
				return fs.SkipDir
			case strings.HasSuffix(name, ".dist-info"):
				f.pyDist(fsys, path.Join(p, "METADATA"), show(path.Dir(p)))
				return fs.SkipDir
			case strings.HasSuffix(name, ".egg-info"):
				f.pyDist(fsys, path.Join(p, "PKG-INFO"), show(path.Dir(p)))
				return fs.SkipDir
			}
			return nil
		}
		if d.Type().IsRegular() {
			f.file(fsys, p, name, d, show)
		}
		return nil
	})
}

// Host searches application directories of the machine itself.
func Host(roots []string, deadline time.Time) []Source {
	f := newFinder("", deadline)
	for _, r := range roots {
		r := filepath.Clean(r)
		f.walk(dirFS(r), ".", func(p string) string { return filepath.Join(r, filepath.FromSlash(p)) })
	}
	return f.sources()
}
