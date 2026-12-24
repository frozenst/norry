package pki

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// checkPerm verifies that the actual permissions are not wider than allowed.
func checkPerm(path string, got, want os.FileMode) error {
	got = got.Perm()
	want = want.Perm()

	if got&^want != 0 {
		return fmt.Errorf(
			"permissions too open on %s: got %04o, want at most %04o",
			path, got, want,
		)
	}

	return nil
}

// newDir ensures a directory exists and validates its permissions.
func newDir(path string, perm os.FileMode) (string, error) {
	if path == "" {
		return "", errors.New("empty directory path")
	}

	dir, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve directory path: %w", err)
	}

	if err := os.MkdirAll(dir, perm); err != nil {
		return "", fmt.Errorf("create directory %s: %w", dir, err)
	}

	info, err := os.Lstat(dir)
	if err != nil {
		return "", fmt.Errorf("stat directory %s: %w", dir, err)
	}

	if !info.IsDir() {
		return "", fmt.Errorf("not a directory: %s", dir)
	}

	if err := checkPerm(dir, info.Mode(), perm); err != nil {
		return "", err
	}

	return dir, nil
}

// newFile creates an empty file if absent, or validates an existing one.
func newFile(path string, perm os.FileMode) (string, error) {
	if path == "" {
		return "", errors.New("empty file path")
	}

	file, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve file path: %w", err)
	}

	f, err := os.OpenFile(
		file,
		os.O_CREATE|os.O_EXCL|os.O_WRONLY,
		perm,
	)

	if err == nil {
		if closeErr := f.Close(); closeErr != nil {
			return "", fmt.Errorf("close file %s: %w", file, closeErr)
		}

		return file, nil
	}

	if !errors.Is(err, fs.ErrExist) {
		return "", fmt.Errorf("create file %s: %w", file, err)
	}

	info, err := os.Lstat(file)
	if err != nil {
		return "", fmt.Errorf("stat file %s: %w", file, err)
	}

	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("not a regular file: %s", file)
	}

	if err := checkPerm(file, info.Mode(), perm); err != nil {
		return "", err
	}

	return file, nil
}

// writeFileAtomic writes data using a temporary file and renames it.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	base := filepath.Base(path)

	f, err := os.CreateTemp(dir, "."+base+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temporary file: %w", err)
	}

	tmp := f.Name()
	defer os.Remove(tmp)

	if err := f.Chmod(perm); err != nil {
		f.Close()
		return fmt.Errorf("chmod temporary file: %w", err)
	}

	if _, err := f.Write(data); err != nil {
		f.Close()
		return fmt.Errorf("write temporary file: %w", err)
	}

	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("sync temporary file: %w", err)
	}

	if err := f.Close(); err != nil {
		return fmt.Errorf("close temporary file: %w", err)
	}

	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}

	return nil
}

// file creates a certificate directory and saves certificate and private key.
func file(dir string, certPEM, keyPEM []byte) error {
	if len(certPEM) == 0 {
		return errors.New("empty certificate")
	}

	if len(keyPEM) == 0 {
		return errors.New("empty private key")
	}

	certDir, err := newDir(dir, 0o755)
	if err != nil {
		return err
	}

	pubPath := filepath.Join(certDir, "public.crt")
	keyPath := filepath.Join(certDir, "private.key")

	if err := writeFileAtomic(pubPath, certPEM, 0o644); err != nil {
		return fmt.Errorf("save certificate: %w", err)
	}

	if err := writeFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return fmt.Errorf("save private key: %w", err)
	}

	return nil
}
