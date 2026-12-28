package pki

import (
	"bytes"
	"context"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheckPerm(t *testing.T) {
	tests := []struct {
		name string
		got  os.FileMode
		want os.FileMode
		err  bool
	}{
		{
			name: "same permissions",
			got:  0600,
			want: 0600,
			err:  false,
		},
		{
			name: "stricter permissions",
			got:  0400,
			want: 0600,
			err:  false,
		},
		{
			name: "more open permissions",
			got:  0644,
			want: 0600,
			err:  true,
		},
		{
			name: "group permissions exceed allowed",
			got:  0640,
			want: 0600,
			err:  true,
		},
		{
			name: "zero permissions",
			got:  0000,
			want: 0600,
			err:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkPerm("test.key", tt.got, tt.want)

			if tt.err {
				require.Error(t, err)
				assert.ErrorContains(t, err, "permissions too open")
			} else {
				require.NoError(t, err)
			}
		})
	}
}

// makeFile creates a regular file and returns its path.
func makeFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(path, []byte("x"), 0o600))
	return path
}

func TestNewDir(t *testing.T) {
	t.Run("creates nested directory", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "a", "b")

		got, err := newDir(path, 0o755)

		require.NoError(t, err)
		assert.Equal(t, path, got)
		assert.DirExists(t, path)
	})

	t.Run("returns absolute path", func(t *testing.T) {
		t.Chdir(t.TempDir())

		got, err := newDir("rel", 0o755)

		require.NoError(t, err)
		assert.True(t, filepath.IsAbs(got), "got %q", got)
	})

	t.Run("empty path", func(t *testing.T) {
		_, err := newDir("", 0o755)
		assert.ErrorContains(t, err, "empty directory path")
	})

	t.Run("path is a file", func(t *testing.T) {
		_, err := newDir(makeFile(t), 0o755)
		assert.ErrorContains(t, err, "create directory")
	})

	t.Run("symlink is rejected", func(t *testing.T) {
		link := filepath.Join(t.TempDir(), "link")
		require.NoError(t, os.Symlink(t.TempDir(), link))

		_, err := newDir(link, 0o755)

		assert.ErrorContains(t, err, "not a directory")
	})

	t.Run("permissions too open", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.Chmod(dir, 0o777))

		_, err := newDir(dir, 0o755)

		assert.ErrorContains(t, err, "permissions too open")
	})
}

func TestWriteFileAtomic(t *testing.T) {
	t.Run("writes and replaces", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "data")

		require.NoError(t, writeFileAtomic(path, []byte("old"), 0o644))
		require.NoError(t, writeFileAtomic(path, []byte("new"), 0o600))

		data, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Equal(t, "new", string(data))

		info, err := os.Stat(path)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		assert.Len(t, entries, 1, "temporary files must not remain")
	})

	t.Run("empty path", func(t *testing.T) {
		err := writeFileAtomic("", nil, 0o600)
		assert.ErrorContains(t, err, "empty file path")
	})

	t.Run("target is a directory", func(t *testing.T) {
		err := writeFileAtomic(t.TempDir(), nil, 0o600)
		assert.ErrorContains(t, err, "not a regular file")
	})

	t.Run("target is a symlink", func(t *testing.T) {
		target := makeFile(t)
		link := filepath.Join(t.TempDir(), "link")
		require.NoError(t, os.Symlink(target, link))

		err := writeFileAtomic(link, []byte("new"), 0o600)

		assert.ErrorContains(t, err, "not a regular file")
		data, err := os.ReadFile(target)
		require.NoError(t, err)
		assert.Equal(t, "x", string(data), "link target must stay unchanged")
	})

	t.Run("parent is a file", func(t *testing.T) {
		err := writeFileAtomic(filepath.Join(makeFile(t), "data"), nil, 0o600)
		assert.ErrorContains(t, err, "inspect target file")
	})

	t.Run("parent does not exist", func(t *testing.T) {
		err := writeFileAtomic(filepath.Join(t.TempDir(), "no", "data"), nil, 0o600)
		assert.ErrorContains(t, err, "create temporary file")
	})
}

func TestFile(t *testing.T) {
	cert, key := []byte("cert"), []byte("key")

	t.Run("saves both files", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "root")

		require.NoError(t, file(dir, cert, key))

		for name, want := range map[string]os.FileMode{"public.crt": 0o644, "private.key": 0o600} {
			info, err := os.Stat(filepath.Join(dir, name))
			require.NoError(t, err)
			assert.Equal(t, want, info.Mode().Perm(), name)
		}
	})

	t.Run("empty input", func(t *testing.T) {
		assert.ErrorContains(t, file(t.TempDir(), nil, key), "empty certificate")
		assert.ErrorContains(t, file(t.TempDir(), cert, nil), "empty private key")
	})

	t.Run("bad directory", func(t *testing.T) {
		err := file(makeFile(t), cert, key)
		assert.ErrorContains(t, err, "prepare certificate directory")
	})

	for name, want := range map[string]string{
		"private.key": "save private key",
		"public.crt":  "save certificate",
	} {
		t.Run(want, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.Chmod(dir, 0o755))
			require.NoError(t, os.Mkdir(filepath.Join(dir, name), 0o755))

			assert.ErrorContains(t, file(dir, cert, key), want)
		})
	}
}

// hook is a slog handler that sabotages writeFileAtomic when it logs msg.
type hook struct {
	slog.Handler
	msg   string
	crash func(tmp string)
}

func (h hook) Handle(ctx context.Context, r slog.Record) error {
	if r.Message == h.msg {
		r.Attrs(func(a slog.Attr) bool {
			if a.Key == "path" {
				h.crash(a.Value.String())
				return false
			}
			return true
		})
	}
	return h.Handler.Handle(ctx, r)
}

// closeFD closes the descriptor behind the writer's back, so that
// the next file operation and f.Close both fail.
func closeFD(t *testing.T, path string) {
	entries, err := os.ReadDir("/proc/self/fd")
	require.NoError(t, err)
	for _, e := range entries {
		target, err := os.Readlink("/proc/self/fd/" + e.Name())
		if err != nil || target != path {
			continue
		}
		fd, err := strconv.Atoi(e.Name())
		require.NoError(t, err)
		require.NoError(t, syscall.Close(fd))
		return
	}
	t.Fatalf("no open descriptor for %s", path)
}

// crashAt installs the hook for one test and returns the log output.
func crashAt(t *testing.T, msg string, crash func(tmp string)) *bytes.Buffer {
	t.Helper()
	buf := &bytes.Buffer{}
	text := slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})

	old, out, flags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(slog.New(hook{Handler: text, msg: msg, crash: crash}))
	t.Cleanup(func() {
		slog.SetDefault(old)
		log.SetOutput(out)
		log.SetFlags(flags)
	})

	return buf
}

// Crash of Chmod and Sync: closeOnFailure gets an error from Close too.
func TestCrash_CloseOnFailure(t *testing.T) {
	for msg, want := range map[string]string{
		"temporary file created": "set permissions",
		"temporary file written": "sync temporary file",
	} {
		t.Run(want, func(t *testing.T) {
			dir, err := filepath.EvalSymlinks(t.TempDir())
			require.NoError(t, err)
			logs := crashAt(t, msg, func(tmp string) { closeFD(t, tmp) })

			err = writeFileAtomic(filepath.Join(dir, "data"), []byte("x"), 0o600)

			assert.ErrorContains(t, err, want)
			assert.ErrorContains(t, err, "close temporary file")
			assert.Contains(t, logs.String(), "failed to close temporary file")
			assertEmptyDir(t, dir)
		})
	}
}

// Crash of Rename and Remove: the deferred function must log a warning.
func TestCrash_DeferCannotRemove(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data")
	// notEmpty creates a directory that neither Rename nor Remove can handle.
	notEmpty := func(dir string) {
		require.NoError(t, os.Mkdir(dir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "x"), nil, 0o600))
	}
	logs := crashAt(t, "temporary file created", func(tmp string) {
		require.NoError(t, os.Remove(tmp))
		notEmpty(tmp)
		notEmpty(path)
	})

	err := writeFileAtomic(path, []byte("x"), 0o600)

	assert.ErrorContains(t, err, "replace")
	assert.Contains(t, logs.String(), "failed to remove temporary file")
}

// A real write failure: the file size limit is temporarily set to zero.
func TestCrash_Write(t *testing.T) {
	dir := t.TempDir()

	var old syscall.Rlimit
	require.NoError(t, syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old))
	require.NoError(t, syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: 0, Max: old.Max}))

	err := writeFileAtomic(filepath.Join(dir, "data"), []byte("x"), 0o600)

	require.NoError(t, syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old))

	assert.ErrorContains(t, err, "write temporary file")
	assertEmptyDir(t, dir)
}

func assertEmptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, entries, "temporary file must be removed")
}
