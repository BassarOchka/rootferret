//go:build !windows

package deps

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A pipe with nobody writing to it blocks whoever opens it for reading.
func TestPipesDoNotBlock(t *testing.T) {
	d := t.TempDir()
	for _, p := range []string{"etc/os-release", "var/lib/dpkg/status", "app/package-lock.json", "app/x.dist-info/METADATA", "app/node_modules/.package-lock.json"} {
		p = filepath.Join(d, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(p, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	r, err := os.OpenRoot(d)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	done := make(chan bool)
	go func() {
		scanRoot(rootFS(r), "c", time.Now().Add(time.Minute))
		Host([]string{d}, time.Now().Add(time.Minute))
		// the pipe appears after the check
		for _, open := range []func(string) (io.ReadCloser, error){
			func(p string) (io.ReadCloser, error) { return rootFS(r).Open(p) },
			func(p string) (io.ReadCloser, error) { return dirFS(d).Open(p) },
		} {
			if f, err := open("etc/os-release"); err == nil {
				f.Close()
			}
		}
		done <- true
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the scan hangs on a pipe")
	}
}

func TestJarBudget(t *testing.T) {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, n := range []string{"a.jar", "b.jar", "c.jar", "d.jar"} {
		w, _ := z.Create(n)
		_, _ = w.Write(make([]byte, 1<<20))
	}
	z.Close()
	budget := int64(2 << 20)
	parseJar(bytes.NewReader(b.Bytes()), int64(b.Len()), 0, &budget, func(string, string) {})
	if budget != 0 {
		t.Fatalf("unpacking went on, budget left: %d", budget)
	}
}
