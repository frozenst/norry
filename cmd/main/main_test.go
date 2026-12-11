package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

var certFiles = []string{"cert/public.crt", "cert/private.key"}

func assertPerm(t *testing.T, path string, want fs.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Errorf("%s: mode %o, want %o", path, got, want)
	}
}

func TestFileCreates(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := file(); err != nil {
		t.Fatal(err)
	}

	assertPerm(t, "cert", 0o755)
	for _, p := range certFiles {
		assertPerm(t, p, 0o600)
	}
}

func TestFileKeepsExisting(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.Mkdir("cert", 0o700); err != nil {
		t.Fatal(err)
	}
	for _, p := range certFiles {
		if err := os.WriteFile(p, []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// two runs in a row must not overwrite anything
	for range 2 {
		if err := file(); err != nil {
			t.Fatal(err)
		}
	}

	for _, p := range certFiles {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if string(data) != "old" {
			t.Errorf("%s was overwritten: %q", p, data)
		}
	}
}

func TestFileCertIsNotDir(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.WriteFile("cert", nil, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := file(); err == nil {
		t.Fatal("expected an error")
	}
}

func TestFilePermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores file permissions")
	}

	tests := []struct {
		name     string
		existing []string
		failed   string
	}{
		{"public.crt", nil, "public.crt"},
		{"private.key", []string{"cert/public.crt"}, "private.key"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			if err := os.Mkdir("cert", 0o700); err != nil {
				t.Fatal(err)
			}
			for _, p := range tt.existing {
				if err := os.WriteFile(p, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Chmod("cert", 0o500); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod("cert", 0o700) })

			err := file()

			if !errors.Is(err, fs.ErrPermission) {
				t.Fatalf("want ErrPermission, got %v", err)
			}
			var pathErr *fs.PathError
			if !errors.As(err, &pathErr) || filepath.Base(pathErr.Path) != tt.failed {
				t.Errorf("error on the wrong file: %v", err)
			}
		})
	}
}

func TestFileNoWorkingDir(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the removed directory trick works only on Linux")
	}
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}

	if err := file(); err == nil {
		t.Fatal("expected an error")
	}
}


func TestCheckUser(t *testing.T) {
	if err := checkUser(0); err != nil {
		t.Errorf("root was rejected: %v", err)
	}
	if err := checkUser(1000); err == nil {
		t.Error("non-root user must be rejected")
	}
}
