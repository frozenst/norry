package pki

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
)

// newDir ensures a directory exists at path with at most perm permissions and returns its absolute path.
func newDir(path string, perm os.FileMode) (string, error) {
	slog.Debug("preparing dir", "path", path, "perm", perm)
	dir, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}

	slog.Debug("get info from the directory", "dir", dir)
	i, err := os.Stat(dir)

	if errors.Is(err, os.ErrNotExist) {
		slog.Debug("dir not found, creating", "dir", dir, "perm", perm)
		if err := os.MkdirAll(dir, perm); err != nil {
			return "", fmt.Errorf("create %s: %w", dir, err)
		}
		return dir, nil
	}

	if err != nil {
		return "", fmt.Errorf("stat %s: %w", dir, err)
	}
	if !i.IsDir() {
		return "", fmt.Errorf("not a directory: %s", dir)
	}

	// bits that are set on disk but not allowed by perm
	if got := i.Mode().Perm(); got&^perm != 0 {
		return "", fmt.Errorf("permissions too open on %s: %o, want %o (run chmod)", dir, got, perm)
	}

	slog.Debug("dir is ok", "dir", dir, "perm", i.Mode().Perm())
	return dir, nil
}

// newFile creates an empty file at path with perm permissions if absent, or validates an existing one.
func newFile(path string, perm os.FileMode) (string, error) {
	slog.Debug("preparing file", "path", path, "perm", perm)

	file, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}

	slog.Debug("get info from the file", "file", file)
	i, err := os.Stat(file)

	if errors.Is(err, os.ErrNotExist) {
		slog.Debug("file not found, creating", "file", file, "perm", perm)

		f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
		if err != nil {
			return "", fmt.Errorf("create %s: %w", file, err)
		}

		if err := f.Close(); err != nil {
			return "", fmt.Errorf("close %s: %w", file, err)
		}

		return file, nil
	}

	if err != nil {
		return "", fmt.Errorf("stat %s: %w", file, err)
	}

	if i.IsDir() {
		return "", fmt.Errorf("not a file: %s", file)
	}

	// bits that are set on disk but not allowed by perm
	if got := i.Mode().Perm(); got&^perm != 0 {
		return "", fmt.Errorf("permissions too open on %s: %o, want %o (run chmod)", file, got, perm)
	}

	slog.Debug("file is ok", "file", file, "perm", i.Mode().Perm())
	return file, nil
}

// file creates a standard certificate directory in dir and writes the certificate and key PEM files.
func file(certPEM []byte, keyPEM []byte) error {
	certDir, err := newDir("cert", 0o755)
	if err != nil {
		return err
	}

	pubPath := filepath.Join(certDir, "public.crt")
	keyPath := filepath.Join(certDir, "private.key")

	if _, err := newFile(keyPath, 0o600); err != nil {
		return err
	}

	if _, err := newFile(pubPath, 0o644); err != nil {
		return err
	}

	if err := os.WriteFile(pubPath, certPEM, 0o644); err != nil {
		return err
	}
	return os.WriteFile(keyPath, keyPEM, 0o600) // keyPEM, not certPEM
}
