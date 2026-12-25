package deps

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	imageCacheVersion = 1        // raise when newer code finds more in an image
	maxImage          = 10 << 30 // unpacked bytes read from one image
	maxKept           = 1 << 30  // bytes of one image written to the cache directory
	imageMark         = "\x01"   // stands for the label, which can change for the same image
)

type image struct {
	ID       string `json:"Id"`
	RepoTags []string
	Size     int64
}

type imageCache struct {
	Version int                 `json:"version"`
	Images  map[string][]Source `json:"images"`
}

// Images reads images that are stored on this machine but not running. The
// engine exports them as an archive (GET only); no container is created. An
// image never changes, so each one is read once and remembered.
func Images(dir string, used map[string]bool, deadline time.Time, progress func(string)) []Source {
	file := filepath.Join(dir, "images.json")
	old := imageCache{}
	if b, err := os.ReadFile(file); err != nil || json.Unmarshal(b, &old) != nil || old.Version != imageCacheVersion {
		old = imageCache{}
	}
	next := imageCache{Version: imageCacheVersion, Images: map[string][]Source{}}
	var out []Source
	for _, sock := range sockets {
		var list []image
		if getJSON(sock, "/images/json", &list) != nil {
			continue
		}
		var info struct{ DockerRootDir string }
		_ = getJSON(sock, "/info", &info)
		sort.Slice(list, func(i, j int) bool { return imageName(list[i]) < imageName(list[j]) })
		for i, im := range list {
			progress(fmt.Sprintf("%d of %d", i+1, len(list)))
			name := imageName(im)
			if name == "" || used[im.ID] { // leftovers without a name, or already read as a running container
				continue
			}
			src, hit := old.Images[im.ID]
			if !hit {
				var err error
				if src, err = readImage(sock, im, info.DockerRootDir, dir, deadline); err != nil {
					log.Printf("image %s: %v", name, err)
					src = []Source{{Location: imageMark, Ecosystem: "os", Note: "This image could not be read: " + err.Error()}}
				} else {
					hit = !time.Now().After(deadline) // read only in part: try again next time
				}
			}
			if hit {
				next.Images[im.ID] = src
			}
			for _, s := range src {
				s.Location = strings.Replace(s.Location, imageMark, "image "+name, 1)
				out = append(out, s)
			}
		}
	}
	if b, err := json.Marshal(next); err == nil {
		if err = os.WriteFile(file+".new", b, 0o600); err == nil {
			err = os.Rename(file+".new", file)
		}
		if err != nil {
			log.Printf("image cache: %v", err)
		}
	}
	return out
}

func imageName(im image) string {
	for _, t := range im.RepoTags {
		if t != "" && t != "<none>:<none>" {
			return t
		}
	}
	return ""
}

func readImage(sock string, im image, engineDir, dir string, deadline time.Time) ([]Source, error) {
	if time.Now().After(deadline) {
		return nil, fmt.Errorf("no time left, it is next in line")
	}
	if im.Size > maxImage {
		return nil, fmt.Errorf("larger than %d GB", maxImage>>30)
	}
	// the engine may write the whole archive to its own disk first
	for _, d := range []string{engineDir, dir} {
		if free, ok := freeBytes(d); ok && free < 2*im.Size+1<<30 {
			return nil, fmt.Errorf("not enough free disk space to export it safely")
		}
	}
	tmp, err := os.MkdirTemp(dir, "image-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	var conf struct{ Config struct{ Env []string } }
	_ = getJSON(sock, "/images/"+im.ID+"/json", &conf)
	resp, err := get(sock, "/images/"+im.ID+"/get", time.Until(deadline))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	fsys, err := unpackImage(resp.Body, tmp)
	if err != nil {
		return nil, err
	}
	out := append(scanRoot(fsys, imageMark, deadline), runtimes(fsys, imageMark, conf.Config.Env)...)
	return out, nil
}

// --- the archive

type layer struct {
	files map[string]*node
	other map[string]bool // files of no interest; they may hide one of a lower layer
	gone  []string        // deleted by this layer
	empty []string        // directories emptied by this layer
}

type unpacker struct {
	dir        string
	n          int
	read, kept int64
}

type countReader struct {
	r io.Reader
	u *unpacker
}

func (c countReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	if c.u.read += int64(n); c.u.read > maxImage {
		return n, fmt.Errorf("unpacks to more than %d GB", maxImage>>30)
	}
	return n, err
}

// unpackImage reads the output of "docker save". Only files that say what is
// installed are kept, under numbered names: names from the image are never
// used as paths on this machine.
func unpackImage(r io.Reader, dir string) (*memFS, error) {
	u := &unpacker{dir: dir}
	layers := map[string]*layer{}
	links := map[string]string{}
	var manifest []struct{ Layers []string }
	unknown := ""
	t := tar.NewReader(r)
	for {
		h, err := t.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		name := path.Clean(h.Name)
		switch h.Typeflag {
		case tar.TypeSymlink: // older engines link layers that are the same
			links[name] = path.Join(path.Dir(name), h.Linkname)
			continue
		case tar.TypeLink:
			links[name] = path.Clean(h.Linkname)
			continue
		case tar.TypeReg:
		default:
			continue
		}
		b := bufio.NewReaderSize(t, 1024)
		head, _ := b.Peek(512)
		var body io.Reader = b
		switch {
		case name == "manifest.json":
			if err := json.NewDecoder(io.LimitReader(b, 16<<20)).Decode(&manifest); err != nil {
				return nil, fmt.Errorf("manifest: %w", err)
			}
			continue
		case len(head) > 1 && head[0] == 0x1f && head[1] == 0x8b:
			z, err := gzip.NewReader(b)
			if err != nil {
				return nil, err
			}
			body = z
		case bytes.HasPrefix(head, []byte{0x28, 0xb5, 0x2f, 0xfd}):
			unknown = "zstd"
			continue
		case len(head) < 262 || string(head[257:262]) != "ustar":
			continue // a config or an index
		}
		l, err := u.layer(countReader{body, u})
		if err != nil {
			return nil, fmt.Errorf("layer: %w", err)
		}
		layers[name] = l
	}
	if len(manifest) == 0 {
		return nil, fmt.Errorf("no manifest in the archive")
	}
	out := newMemFS()
	for _, name := range manifest[0].Layers {
		name = path.Clean(name)
		for i := 0; i < 5 && layers[name] == nil && links[name] != ""; i++ {
			name = links[name]
		}
		l := layers[name]
		if l == nil {
			if unknown != "" {
				return nil, fmt.Errorf("its layers use %s compression, which is not supported yet", unknown)
			}
			continue // an empty layer
		}
		out.apply(l)
	}
	return out, nil
}

func (u *unpacker) layer(r io.Reader) (*layer, error) {
	l := &layer{files: map[string]*node{}, other: map[string]bool{}}
	t := tar.NewReader(r)
	for {
		h, err := t.Next()
		if err == io.EOF {
			return l, nil
		}
		if err != nil {
			return nil, err
		}
		p := strings.TrimPrefix(path.Clean("/"+h.Name), "/")
		if p == "" {
			continue
		}
		base := path.Base(p)
		if base == ".wh..wh..opq" {
			l.empty = append(l.empty, path.Dir(p))
			continue
		}
		if name, ok := strings.CutPrefix(base, ".wh."); ok {
			l.gone = append(l.gone, path.Join(path.Dir(p), name))
			continue
		}
		mode := h.FileInfo().Mode()
		switch h.Typeflag {
		case tar.TypeSymlink:
			l.files[p] = &node{link: h.Linkname, mode: os.ModeSymlink}
			continue
		case tar.TypeLink:
			if n := l.files[strings.TrimPrefix(path.Clean("/"+h.Linkname), "/")]; n != nil {
				l.files[p] = n
			} else {
				l.other[p] = true
			}
			continue
		case tar.TypeReg:
		case tar.TypeDir:
			continue
		default:
			l.other[p] = true
			continue
		}
		n := &node{mode: mode.Perm(), size: h.Size}
		if runtimeFiles[p] { // only its presence matters
			l.files[p] = n
			continue
		}
		var body io.Reader = t
		switch wanted(p, h.Size, mode) {
		case no:
			l.other[p] = true
			continue
		case program: // Go programs carry their list of modules, others are of no use
			b := bufio.NewReaderSize(t, 64)
			if m, _ := b.Peek(4); string(m) != "\x7fELF" {
				l.other[p] = true
				continue
			}
			body = b
		}
		u.n++
		n.file = filepath.Join(u.dir, fmt.Sprintf("%06d", u.n))
		f, err := os.OpenFile(n.file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, err
		}
		c, err := io.Copy(f, body)
		if e := f.Close(); err == nil {
			err = e
		}
		if err != nil {
			return nil, err
		}
		if wanted(p, h.Size, mode) == program && !isGo(n.file) {
			os.Remove(n.file)
			l.other[p] = true
			continue
		}
		if u.kept += c; u.kept > maxKept {
			return nil, fmt.Errorf("more than %d GB of programs and archives", maxKept>>30)
		}
		l.files[p] = n
	}
}

type want int

const (
	no want = iota
	yes
	program
)

// wanted mirrors what osPackages and finder read.
func wanted(p string, size int64, mode os.FileMode) want {
	base, ext := path.Base(p), strings.ToLower(path.Ext(p))
	switch {
	case size > 256<<20:
		return no
	case p == "etc/os-release" || p == "usr/lib/os-release", p == "var/lib/dpkg/status", strings.HasPrefix(p, "var/lib/dpkg/status.d/"),
		p == "lib/apk/db/installed" || p == "usr/lib/apk/db/installed",
		strings.HasPrefix(p, "var/lib/pacman/local/") && base == "desc",
		strings.HasPrefix(p, "var/lib/rpm/"), strings.HasPrefix(p, "usr/lib/sysimage/rpm/"):
		return yes
	}
	switch base {
	case "package.json":
		if strings.Contains(p, "node_modules/") {
			return yes
		}
		return no
	case "package-lock.json", ".package-lock.json", "composer.lock", "Gemfile.lock", "Cargo.lock", "METADATA", "PKG-INFO":
		return yes
	}
	switch ext {
	case ".jar", ".war", ".ear", ".gemspec":
		return yes
	}
	if strings.HasSuffix(base, ".deps.json") {
		return yes
	}
	if size > 500<<10 && mode&0o111 != 0 {
		return program
	}
	return no
}
