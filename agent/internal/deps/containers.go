package deps

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"rootferret-agent/internal/collect"
	"rootferret-agent/internal/run"
)

var (
	containerID = regexp.MustCompile(`[0-9a-f]{64}`)
	hostname    = regexp.MustCompile(`^[\w.\-]{1,253}$`)
)

type container struct {
	id, name, image, imageID string
	pid                      int
}

// Containers reads the file systems of RUNNING containers through
// /proc/PID/root. That covers Docker, Podman, containerd and Kubernetes alike.
// used collects the images they were started from.
func Containers(deadline time.Time, used map[string]bool) []Source {
	var out []Source
	list := running()
	for i, c := range list {
		// containers started from one image share their packages
		if c.imageID != "" && used[c.imageID] {
			continue
		}
		if c.imageID != "" {
			used[c.imageID] = true
		}
		out = append(out, c.scan(deadline)...)
		if rest := len(list) - i - 1; rest > 0 && (time.Now().After(deadline) || len(out) >= maxSources) {
			out = append(out, incomplete("containers", fmt.Sprintf("the scan reached its limit before %d more container(s)", rest)))
			break
		}
	}
	return out
}

func running() []container {
	byID := map[string]container{}
	files, _ := filepath.Glob("/proc/[0-9]*/cgroup")
	for _, p := range files {
		b, _ := os.ReadFile(p)
		id := containerID.FindString(string(b))
		pid, _ := strconv.Atoi(strings.Split(p, "/")[2])
		if id == "" || sameRoot(pid) {
			continue
		}
		if c, ok := byID[id]; !ok || pid < c.pid {
			byID[id] = container{id: id, name: id[:12], pid: pid}
		}
	}
	if len(byID) == 0 {
		return nil
	}
	for _, sock := range sockets {
		for _, d := range list(sock) {
			if c, ok := byID[d.ID]; ok {
				c.image, c.imageID = d.Image, d.ImageID
				if len(d.Names) > 0 {
					c.name = strings.TrimPrefix(d.Names[0], "/")
				}
				byID[d.ID] = c
			}
		}
	}
	var out []container
	for _, c := range byID {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// sameRoot: a process in a container's cgroup that still sees the host's files.
func sameRoot(pid int) bool {
	a, err1 := os.Stat(fmt.Sprintf("/proc/%d/root/", pid))
	b, err2 := os.Stat("/")
	return err1 != nil || err2 != nil || os.SameFile(a, b)
}

type listed struct {
	ID, Image, ImageID string
	Names              []string
}

var sockets = []string{"/var/run/docker.sock", "/run/podman/podman.sock"}

// HasEngine: a Docker or Podman socket is there.
func HasEngine() bool {
	for _, s := range sockets {
		if st, err := os.Stat(s); err == nil && st.Mode()&os.ModeSocket != 0 {
			return true
		}
	}
	return false
}

// HasContainers also covers Kubernetes, which has neither socket.
func HasContainers() bool { return HasEngine() || len(running()) > 0 }

// get is the only way to the container engine, and it can only read.
func get(sock, p string, timeout time.Duration) (*http.Response, error) {
	c := http.Client{
		Timeout: timeout,
		Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "unix", sock)
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := c.Get("http://engine" + p)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("the container engine answered %s", resp.Status)
	}
	return resp, nil
}

func getJSON(sock, p string, v any) error {
	resp, err := get(sock, p, 30*time.Second)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return json.NewDecoder(io.LimitReader(resp.Body, maxFile)).Decode(v)
}

func list(sock string) (l []listed) {
	_ = getJSON(sock, "/containers/json", &l)
	return l
}

func (c container) scan(deadline time.Time) []Source {
	dir := fmt.Sprintf("/proc/%d/root", c.pid)
	// os.Root refuses links that lead outside, so a hostile container can't
	// point the agent at files of the host.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil // stopped meanwhile
	}
	defer root.Close()
	if c.image == "" { // Kubernetes: the hostname is the pod name
		if h := strings.TrimSpace(string(readFile(rootFS(root), "etc/hostname"))); hostname.MatchString(h) {
			c.name = h
		}
	}
	label := "container " + c.name
	if c.image != "" && !strings.HasPrefix(c.image, "sha256:") {
		label += " (" + c.image + ")"
	}
	env, _ := os.ReadFile(fmt.Sprintf("/proc/%d/environ", c.pid)) // only the versions in runtimeList are looked at
	return append(scanRoot(rootFS(root), label, deadline), runtimes(rootFS(root), label, strings.Split(string(env), "\x00"))...)
}

func scanRoot(fsys fs.FS, label string, deadline time.Time) []Source {
	var out []Source
	h := collect.ParseOSRelease(string(firstFile(fsys, "etc/os-release", "usr/lib/os-release")))
	pkgs, mgr, note := osPackages(fsys)
	if len(pkgs) > 0 || note != "" {
		h.PkgManager = mgr
		h.Kernel = "container" // a container runs on the host's kernel
		if h.PrettyName == "" {
			h.PrettyName = h.OSID
		}
		out = append(out, Source{Location: label, Ecosystem: "os", Host: &h, Packages: pkgs, Note: note})
	}

	f := newFinder(label+": ", deadline)
	show := func(p string) string { return path.Join("/", p) }
	top, _ := fs.ReadDir(fsys, ".")
	for _, d := range top {
		switch d.Name() {
		case "proc", "sys", "dev", "run", "tmp", "etc", "boot", "usr", "var", "lib", "lib32", "lib64", "libx32", "bin", "sbin", "media", "mnt":
			continue
		}
		f.walk(fsys, d.Name(), show)
	}
	// Images often put a program straight into /usr/bin, past the package manager.
	extra := []string{"usr/local", "usr/src", "usr/app", "usr/share/nginx/html", "var/www", "var/lib/app", "usr/lib/node_modules", "usr/bin", "usr/sbin"}
	for _, d := range top { // usually links to the ones above
		if n := d.Name(); d.IsDir() && (n == "bin" || n == "sbin") {
			extra = append(extra, n)
		}
	}
	if len(pkgs) == 0 { // built from scratch: programs may be anywhere
		extra = append(extra, "usr/lib", "lib")
	}
	for _, p := range extra {
		if st, err := fs.Stat(fsys, p); err == nil && st.IsDir() {
			f.walk(fsys, p, show)
		}
	}
	return append(out, f.sources()...)
}

func firstFile(fsys fs.FS, paths ...string) []byte {
	for _, p := range paths {
		if b := readFile(fsys, p); b != nil {
			return b
		}
	}
	return nil
}

// copyRpmDB: rpm resolves /proc/PID/root to "/", so given the container's path
// it would silently read the HOST's database. It has to work on a copy.
func copyRpmDB(fsys fs.FS, dir string, ents []fs.DirEntry) (string, error) {
	tmp, err := os.MkdirTemp(os.Getenv("CACHE_DIRECTORY"), "rpmdb-") // set by systemd; otherwise the temp directory
	if err != nil {
		return "", err
	}
	left := int64(300 << 20)
	for _, e := range ents {
		if !e.Type().IsRegular() {
			continue
		}
		if err = copyFile(fsys, path.Join(dir, e.Name()), filepath.Join(tmp, filepath.Base(e.Name())), &left); err != nil {
			os.RemoveAll(tmp)
			return "", err
		}
	}
	return tmp, nil
}

func giveToNobody(dir string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	ents, err := os.ReadDir(dir)
	for _, e := range ents {
		if err == nil {
			err = os.Lchown(filepath.Join(dir, e.Name()), run.Nobody, run.Nobody)
		}
	}
	if err == nil {
		err = os.Lchown(dir, run.Nobody, run.Nobody)
	}
	return err
}

func copyFile(fsys fs.FS, from, to string, left *int64) error {
	in, err := openRegular(fsys, from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	n, err := io.Copy(out, io.LimitReader(in, *left+1))
	if *left -= n; *left < 0 && err == nil {
		err = fmt.Errorf("larger than 300 MB")
	}
	if e := out.Close(); err == nil {
		err = e
	}
	return err
}

func osPackages(fsys fs.FS) (pkgs []collect.Package, mgr, note string) {
	if b := readFile(fsys, "var/lib/dpkg/status"); len(b) > 0 {
		pkgs = collect.ParseDpkgStatus(string(b))
	}
	if ents, _ := fs.ReadDir(fsys, "var/lib/dpkg/status.d"); len(ents) > 0 { // distroless
		for _, e := range ents {
			if !strings.HasSuffix(e.Name(), ".md5sums") {
				pkgs = append(pkgs, collect.ParseDpkgStatus(string(readFile(fsys, "var/lib/dpkg/status.d/"+e.Name())))...)
			}
		}
	}
	if len(pkgs) > 0 {
		return pkgs, "apt", ""
	}
	if b := firstFile(fsys, "lib/apk/db/installed", "usr/lib/apk/db/installed"); len(b) > 0 {
		return collect.ParseApk(string(b)), "apk", ""
	}
	if ents, _ := fs.ReadDir(fsys, "var/lib/pacman/local"); len(ents) > 0 {
		for _, e := range ents {
			lines := strings.Split(string(readFile(fsys, "var/lib/pacman/local/"+e.Name()+"/desc")), "\n")
			kv := map[string]string{}
			for i := 0; i+1 < len(lines); i++ {
				kv[lines[i]] = lines[i+1]
			}
			if kv["%NAME%"] != "" {
				pkgs = append(pkgs, collect.Package{Name: kv["%NAME%"], Version: kv["%VERSION%"]})
			}
		}
		return pkgs, "pacman", ""
	}
	for _, p := range []string{"usr/lib/sysimage/rpm", "var/lib/rpm"} {
		ents, _ := fs.ReadDir(fsys, p) // through os.Root: fails for a link leading out
		has := false
		for _, e := range ents {
			has = has || strings.HasPrefix(e.Name(), "rpmdb.sqlite") || e.Name() == "Packages" || e.Name() == "Packages.db"
		}
		if !has {
			continue
		}
		if !run.Exists("rpm") {
			return nil, "rpm", "This image uses RPM. Install the rpm tool on the host to read its package list."
		}
		tmp, err := copyRpmDB(fsys, p, ents)
		if err != nil {
			return nil, "rpm", "The RPM database of this image could not be copied: " + err.Error()
		}
		defer func() {
			_ = os.Lchown(tmp, os.Geteuid(), os.Getegid()) // the service has no right to delete in a directory of nobody
			os.RemoveAll(tmp)
		}()
		// The file comes from the container, so it is parsed without root rights.
		if err = giveToNobody(tmp); err != nil {
			return nil, "rpm", "The RPM database of this image could not be prepared: " + err.Error()
		}
		out, _, err := run.AsNobody(time.Minute, "rpm", append([]string{"--dbpath", tmp}, collect.RpmQuery...)...)
		if pkgs = collect.ParseRpm(out); len(pkgs) == 0 {
			return nil, "rpm", fmt.Sprintf("The RPM database of this image could not be read (%v).", err)
		}
		return pkgs, "rpm", ""
	}
	return nil, "", ""
}
