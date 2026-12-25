package deps

import (
	"debug/buildinfo"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"
	"time"
)

// memFS is the merged tree of an image. Names live in memory only; contents
// are numbered files in the cache directory.
type memFS struct {
	nodes map[string]*node
	dirs  map[string]map[string]bool // directory -> names in it
}

type node struct {
	mode fs.FileMode
	size int64
	link string // target of a symbolic link
	file string // "" = known to exist, contents not kept
}

func newMemFS() *memFS {
	return &memFS{nodes: map[string]*node{}, dirs: map[string]map[string]bool{".": {}}}
}

func (m *memFS) put(p string, n *node) {
	if _, dir := m.dirs[p]; dir {
		m.removeAll(p)
	}
	m.nodes[p] = n
	for p != "." {
		d := path.Dir(p)
		if m.nodes[d] != nil && m.nodes[d].link == "" {
			delete(m.nodes, d) // a directory took the place of a file
		}
		known := m.dirs[d] != nil
		if !known {
			m.dirs[d] = map[string]bool{}
		}
		m.dirs[d][path.Base(p)] = true
		if known {
			return
		}
		p = d
	}
}

func (m *memFS) removeAll(p string) {
	for c := range m.dirs[p] {
		m.removeAll(path.Join(p, c))
	}
	if p != "." {
		delete(m.dirs, p)
		delete(m.nodes, p)
		if d := m.dirs[path.Dir(p)]; d != nil {
			delete(d, path.Base(p))
		}
	}
}

func (m *memFS) apply(l *layer) {
	for _, d := range l.empty {
		for c := range m.dirs[d] {
			m.removeAll(path.Join(d, c))
		}
	}
	for _, p := range l.gone {
		m.removeAll(p)
	}
	for p := range l.other {
		if m.nodes[p] != nil {
			m.removeAll(p)
		}
	}
	for p, n := range l.files {
		if n.link != "" && m.dirs[p] != nil && len(m.dirs[p]) > 0 {
			continue // tar keeps a directory over a link to one
		}
		m.put(p, n)
	}
}

// resolve follows links inside the image, never outside of it.
func (m *memFS) resolve(p string) (string, bool) {
	if !fs.ValidPath(p) {
		return "", false
	}
	done, rest := ".", strings.Split(p, "/")
	for hops := 0; len(rest) > 0; {
		next := path.Join(done, rest[0])
		if rest[0] == ".." {
			next = path.Dir(done)
		}
		rest = rest[1:]
		n := m.nodes[next]
		if n == nil || n.link == "" {
			done = next
			continue
		}
		if hops++; hops > 40 {
			return "", false
		}
		t := path.Clean(n.link)
		if strings.HasPrefix(t, "/") {
			done, t = ".", strings.TrimPrefix(t, "/")
		}
		if t != "" && t != "." {
			rest = append(strings.Split(t, "/"), rest...)
		}
	}
	_, dir := m.dirs[done]
	return done, dir || m.nodes[done] != nil
}

type memInfo struct {
	name string
	size int64
	mode fs.FileMode
}

func (i memInfo) Name() string               { return i.name }
func (i memInfo) Size() int64                { return i.size }
func (i memInfo) Mode() fs.FileMode          { return i.mode }
func (i memInfo) ModTime() time.Time         { return time.Time{} }
func (i memInfo) IsDir() bool                { return i.mode.IsDir() }
func (i memInfo) Sys() any                   { return nil }
func (i memInfo) Type() fs.FileMode          { return i.mode.Type() }
func (i memInfo) Info() (fs.FileInfo, error) { return i, nil }

func (m *memFS) info(p, name string) memInfo {
	if _, dir := m.dirs[p]; dir {
		return memInfo{name, 0, fs.ModeDir | 0o755}
	}
	n := m.nodes[p]
	return memInfo{name, n.size, n.mode}
}

func (m *memFS) Stat(p string) (fs.FileInfo, error) {
	r, ok := m.resolve(p)
	if !ok {
		return nil, &fs.PathError{Op: "stat", Path: p, Err: fs.ErrNotExist}
	}
	return m.info(r, path.Base(p)), nil
}

func (m *memFS) ReadDir(p string) ([]fs.DirEntry, error) {
	r, ok := m.resolve(p)
	if !ok || m.dirs[r] == nil {
		return nil, &fs.PathError{Op: "readdir", Path: p, Err: fs.ErrNotExist}
	}
	var out []fs.DirEntry
	for n := range m.dirs[r] {
		out = append(out, m.info(path.Join(r, n), n))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out, nil
}

type memFile struct {
	*os.File
	info memInfo
}

func (f memFile) Stat() (fs.FileInfo, error) { return f.info, nil }

func (m *memFS) Open(p string) (fs.File, error) {
	r, ok := m.resolve(p)
	if !ok || m.nodes[r] == nil || m.nodes[r].file == "" {
		return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrNotExist}
	}
	f, err := os.Open(m.nodes[r].file)
	if err != nil {
		return nil, err
	}
	return memFile{f, m.info(r, path.Base(p))}, nil
}

func isGo(file string) bool {
	_, err := buildinfo.ReadFile(file)
	return err == nil
}
