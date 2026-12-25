package deps

import (
	"archive/zip"
	"bufio"
	"bytes"
	"debug/buildinfo"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

// nonblockFS opens files without waiting, which only matters for a pipe that
// takes a file's place between the check and the opening.
type nonblockFS struct {
	fs.FS
	open func(name string) (*os.File, error)
}

func (f nonblockFS) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	h, err := f.open(name)
	if err != nil {
		return nil, err // not a typed nil
	}
	return h, nil
}

func (f nonblockFS) Stat(name string) (fs.FileInfo, error)      { return fs.Stat(f.FS, name) }
func (f nonblockFS) ReadDir(name string) ([]fs.DirEntry, error) { return fs.ReadDir(f.FS, name) }

func dirFS(p string) fs.FS {
	return nonblockFS{os.DirFS(p), func(n string) (*os.File, error) {
		return os.OpenFile(filepath.Join(p, filepath.FromSlash(n)), os.O_RDONLY|nonblock, 0)
	}}
}

func rootFS(r *os.Root) fs.FS {
	return nonblockFS{r.FS(), func(n string) (*os.File, error) { return r.OpenFile(n, os.O_RDONLY|nonblock, 0) }}
}

// openRegular opens p only if it is an ordinary file. Opening a pipe would
// block the agent for good, and opening a device can have side effects; whoever
// controls a container or a home directory can put either in place of a file.
func openRegular(fsys fs.FS, p string) (fs.File, error) {
	if st, err := fs.Stat(fsys, p); err != nil {
		return nil, err
	} else if !st.Mode().IsRegular() {
		return nil, fs.ErrInvalid
	}
	f, err := fsys.Open(p)
	if err != nil {
		return nil, err
	}
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() { // replaced in between
		f.Close()
		return nil, fs.ErrInvalid
	}
	return f, nil
}

func readFile(fsys fs.FS, p string) []byte {
	f, err := openRegular(fsys, p)
	if err != nil {
		return nil
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil || len(b) > maxFile {
		return nil
	}
	return b
}

func (f *finder) file(fsys fs.FS, p, name string, d fs.DirEntry, show func(string) string) {
	add := func(eco string) func(n, v string) {
		loc := show(p)
		return func(n, v string) { f.add(loc, eco, n, v) }
	}
	switch name {
	case "package-lock.json":
		// installed modules next to it are the better source
		if _, err := fs.Stat(fsys, path.Join(path.Dir(p), "node_modules")); err != nil {
			parseNpmLock(readFile(fsys, p), add("npm"))
		}
		return
	case "composer.lock":
		parseComposer(readFile(fsys, p), add("Packagist"))
		return
	case "Gemfile.lock":
		parseGemfile(string(readFile(fsys, p)), add("RubyGems"))
		return
	case "Cargo.lock":
		parseCargo(string(readFile(fsys, p)), add("crates.io"))
		return
	}
	ext := strings.ToLower(path.Ext(name))
	switch {
	case strings.HasSuffix(name, ".deps.json"):
		parseDotnet(readFile(fsys, p), add("NuGet"))
	case ext == ".jar" || ext == ".war" || ext == ".ear":
		if h, err := openRegular(fsys, p); err == nil {
			defer h.Close()
			st, e := h.Stat()
			if r, ok := h.(io.ReaderAt); ok && e == nil {
				type np struct{ n, v string }
				var in []np
				budget := int64(1 << 30)
				parseJar(r, st.Size(), 0, &budget, func(n, v string) { in = append(in, np{n, v}) })
				loc := show(p)
				if len(in) == 1 && ext == ".jar" { // a plain library: list the lib directory once
					loc = show(path.Dir(p))
				}
				for _, x := range in {
					f.add(loc, "Maven", x.n, x.v)
				}
			}
		}
	default:
		info, err := d.Info()
		if err == nil && info.Size() > 500<<10 && (info.Mode()&0o111 != 0 || ext == ".exe") {
			f.goBinary(fsys, p, show(p))
		}
	}
}

// --- JavaScript

type npmPkg struct {
	Version string `json:"version"`
	Name    string `json:"name"`
	Dev     bool   `json:"dev"`
	Link    bool   `json:"link"`
}

func parseNpmLock(b []byte, add func(n, v string)) {
	var l struct {
		Packages     map[string]json.RawMessage `json:"packages"`
		Dependencies map[string]json.RawMessage `json:"dependencies"`
	}
	if json.Unmarshal(b, &l) != nil {
		return
	}
	if len(l.Packages) > 0 { // lockfile v2, v3
		for k, raw := range l.Packages {
			var p npmPkg
			i := strings.LastIndex(k, "node_modules/")
			if i < 0 || json.Unmarshal(raw, &p) != nil || p.Dev || p.Link {
				continue
			}
			n := k[i+len("node_modules/"):]
			if p.Name != "" { // installed under an alias
				n = p.Name
			}
			add(n, p.Version)
		}
		return
	}
	var v1 func(map[string]json.RawMessage, int)
	v1 = func(m map[string]json.RawMessage, depth int) {
		for n, raw := range m {
			var p struct {
				Version      string                     `json:"version"`
				Dev          bool                       `json:"dev"`
				Dependencies map[string]json.RawMessage `json:"dependencies"`
			}
			if depth > 50 || json.Unmarshal(raw, &p) != nil || p.Dev {
				continue
			}
			add(n, p.Version)
			v1(p.Dependencies, depth+1)
		}
	}
	v1(l.Dependencies, 0)
}

// nodeModules reads what is actually installed: npm's own index if there is
// one, otherwise every package.json.
func (f *finder) nodeModules(fsys fs.FS, dir, loc string) {
	add := func(n, v string) { f.add(loc, "npm", n, v) }
	if b := readFile(fsys, path.Join(dir, ".package-lock.json")); b != nil {
		parseNpmLock(b, add)
		return
	}
	_ = fs.WalkDir(fsys, dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if f.entries++; f.entries > maxEntries {
			return fs.SkipAll
		}
		if d.IsDir() || d.Name() != "package.json" {
			return nil
		}
		// only <node_modules>/<name>/package.json or <node_modules>/@scope/<name>/package.json
		rel := p[strings.LastIndex(p, "node_modules/")+len("node_modules/"):]
		want := 1
		if strings.HasPrefix(rel, "@") {
			want = 2
		}
		if strings.Count(rel, "/") != want {
			return nil
		}
		var m struct{ Name, Version string }
		if json.Unmarshal(readFile(fsys, p), &m) == nil {
			add(m.Name, m.Version)
		}
		return nil
	})
}

// --- Python

var pyNorm = regexp.MustCompile(`[-_.]+`)

func (f *finder) pyDist(fsys fs.FS, p, loc string) {
	var n, v string
	sc := bufio.NewScanner(bytes.NewReader(readFile(fsys, p)))
	for sc.Scan() && sc.Text() != "" { // headers end at the first empty line
		if k, val, ok := strings.Cut(sc.Text(), ": "); ok {
			switch k {
			case "Name":
				n = pyNorm.ReplaceAllString(strings.ToLower(val), "-")
			case "Version":
				v = val
			}
		}
	}
	f.add(loc, "PyPI", n, v)
}

// --- Go

func (f *finder) goBinary(fsys fs.FS, p, loc string) {
	h, err := openRegular(fsys, p)
	if err != nil {
		return
	}
	defer h.Close()
	r, ok := h.(io.ReaderAt)
	if !ok {
		return
	}
	magic := make([]byte, 4)
	if _, err := r.ReadAt(magic, 0); err != nil || (string(magic) != "\x7fELF" && string(magic[:2]) != "MZ") {
		return
	}
	bi, err := buildinfo.Read(r)
	if err != nil {
		return
	}
	// "go1.22.1 X:exp" -> "1.22.1"
	if gv, _, _ := strings.Cut(strings.TrimPrefix(bi.GoVersion, "go"), " "); gv != "" && gv[0] >= '0' && gv[0] <= '9' {
		f.add(loc, "Go", "stdlib", gv)
	}
	if v := bi.Main.Version; v != "" && v != "(devel)" {
		f.add(loc, "Go", bi.Main.Path, goVersion(v))
	}
	for _, m := range bi.Deps {
		if m.Replace != nil {
			m = m.Replace
		}
		if m.Version == "" || m.Version == "(devel)" { // replaced by a local directory
			continue
		}
		f.add(loc, "Go", m.Path, goVersion(m.Version))
	}
}

func goVersion(v string) string {
	v, _, _ = strings.Cut(strings.TrimPrefix(v, "v"), "+") // "+incompatible", "+dirty"
	return v
}

// --- Java

// parseJar unpacks at most budget bytes in total, so an archive made to
// explode can't keep the scan busy.
func parseJar(r io.ReaderAt, size int64, depth int, budget *int64, add func(n, v string)) {
	z, err := zip.NewReader(r, size)
	if err != nil {
		return
	}
	for _, e := range z.File {
		if *budget <= 0 {
			return
		}
		switch {
		case strings.HasPrefix(e.Name, "META-INF/maven/") && strings.HasSuffix(e.Name, "/pom.properties"):
			b := readZip(e, 1<<20, budget)
			kv := map[string]string{}
			for _, line := range strings.Split(string(b), "\n") {
				if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
					kv[strings.TrimSpace(k)] = strings.TrimSpace(v)
				}
			}
			if kv["groupId"] != "" && kv["artifactId"] != "" {
				add(kv["groupId"]+":"+kv["artifactId"], kv["version"])
			}
		case depth < 2 && strings.HasSuffix(e.Name, ".jar"): // Spring Boot, WAR
			if b := readZip(e, maxFile, budget); b != nil {
				parseJar(bytes.NewReader(b), int64(len(b)), depth+1, budget, add)
			}
		}
	}
}

func readZip(e *zip.File, limit int64, budget *int64) []byte {
	h, err := e.Open()
	if err != nil {
		return nil
	}
	defer h.Close()
	b, err := io.ReadAll(io.LimitReader(h, limit+1)) // the size in the header can lie
	*budget -= int64(len(b))
	if err != nil || int64(len(b)) > limit {
		return nil
	}
	return b
}

// --- PHP, Ruby, Rust, .NET

func parseComposer(b []byte, add func(n, v string)) {
	var l struct {
		Packages []struct{ Name, Version string } `json:"packages"`
	}
	if json.Unmarshal(b, &l) == nil {
		for _, p := range l.Packages {
			add(p.Name, strings.TrimPrefix(p.Version, "v"))
		}
	}
}

var gemSpec = regexp.MustCompile(`^(.+?)-(\d[\w.]*)(-[\w\-]+)?\.gemspec$`)

// gems lists installed Ruby gems by the names of their specification files.
func (f *finder) gems(fsys fs.FS, dir, loc string) {
	for _, d := range []string{dir, path.Join(dir, "default")} {
		ents, _ := fs.ReadDir(fsys, d)
		for _, e := range ents {
			if m := gemSpec.FindStringSubmatch(e.Name()); m != nil {
				f.add(loc, "RubyGems", m[1], m[2])
			}
		}
	}
}

var gemLine = regexp.MustCompile(`^    ([\w.\-]+) \(([^)]+)\)$`)

func parseGemfile(s string, add func(n, v string)) {
	in := false
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimRight(line, "\r")
		if line != "" && line[0] != ' ' {
			in = line == "GEM"
		}
		if m := gemLine.FindStringSubmatch(line); in && m != nil {
			v := m[2]
			if n, plat, ok := strings.Cut(v, "-"); ok && strings.ContainsAny(plat, "xaduj") { // 1.15.0-x86_64-linux
				v = n
			}
			add(m[1], v)
		}
	}
}

func parseCargo(s string, add func(n, v string)) {
	for _, block := range strings.Split(s, "[[package]]")[1:] {
		kv := map[string]string{}
		for _, line := range strings.Split(block, "\n") {
			if k, v, ok := strings.Cut(line, " = "); ok {
				kv[k] = strings.Trim(strings.TrimSpace(v), `"`)
			}
		}
		if strings.HasPrefix(kv["source"], "registry+") {
			add(kv["name"], kv["version"])
		}
	}
}

func parseDotnet(b []byte, add func(n, v string)) {
	var l struct {
		Libraries map[string]struct {
			Type string `json:"type"`
		} `json:"libraries"`
	}
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	if json.Unmarshal(b, &l) == nil {
		for k, v := range l.Libraries {
			if n, ver, ok := strings.Cut(k, "/"); ok && v.Type == "package" {
				add(n, ver)
			}
		}
	}
}
