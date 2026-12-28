package pki

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// makeFile creates a regular file and returns its path.
func makeFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(path, []byte("x"), 0o600))
	return path
}

func TestFile(t *testing.T) {
	cert, key := []byte("cert"), []byte("key")

	t.Run("saves both files", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "root")

		require.NoError(t, saveCertAndKey(dir, cert, key))

		for name, want := range map[string]os.FileMode{"public.crt": 0o644, "private.key": 0o600} {
			info, err := os.Stat(filepath.Join(dir, name))
			require.NoError(t, err)
			assert.Equal(t, want, info.Mode().Perm(), name)
		}
	})

	t.Run("empty input", func(t *testing.T) {
		assert.ErrorContains(t, saveCertAndKey(t.TempDir(), nil, key), "empty certificate")
		assert.ErrorContains(t, saveCertAndKey(t.TempDir(), cert, nil), "empty private key")
	})

	t.Run("bad directory", func(t *testing.T) {
		err := saveCertAndKey(makeFile(t), cert, key)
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

			assert.ErrorContains(t, saveCertAndKey(dir, cert, key), want)
		})
	}
}
