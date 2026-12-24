package pki

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
)

// checkPerm verifies that the actual permissions do not exceed the allowed permissions.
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

// newDir ensures that a directory exists and validates its type and permissions.
func newDir(path string, perm os.FileMode) (string, error) {
	if path == "" {
		return "", errors.New("empty directory path")
	}

	dir, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve directory path %q: %w", path, err)
	}

	slog.Debug("resolved directory path", "path", dir)

	if err := os.MkdirAll(dir, perm); err != nil {
		return "", fmt.Errorf("create directory %s: %w", dir, err)
	}

	info, err := os.Lstat(dir)
	if err != nil {
		return "", fmt.Errorf("inspect directory %s: %w", dir, err)
	}

	if !info.IsDir() {
		return "", fmt.Errorf("not a directory: %s", dir)
	}

	if err := checkPerm(dir, info.Mode(), perm); err != nil {
		return "", err
	}

	slog.Debug("directory is ready",
		"path", dir,
		"permissions", fmt.Sprintf("%04o", info.Mode().Perm()),
	)

	return dir, nil
}

// newFile creates an empty file if it does not exist, or validates an existing regular file.
func newFile(path string, perm os.FileMode) (string, error) {
	if path == "" {
		return "", errors.New("empty file path")
	}

	file, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve file path %q: %w", path, err)
	}

	f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err == nil {
		if closeErr := f.Close(); closeErr != nil {
			return "", fmt.Errorf("close file %s: %w", file, closeErr)
		}

		slog.Debug("file created",
			"path", file,
			"permissions", fmt.Sprintf("%04o", perm.Perm()),
		)

		return file, nil
	}

	if !errors.Is(err, fs.ErrExist) {
		return "", fmt.Errorf("create file %s: %w", file, err)
	}

	info, err := os.Lstat(file)
	if err != nil {
		return "", fmt.Errorf("inspect file %s: %w", file, err)
	}

	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("not a regular file: %s", file)
	}

	if err := checkPerm(file, info.Mode(), perm); err != nil {
		return "", err
	}

	slog.Debug("using existing file",
		"path", file,
		"permissions", fmt.Sprintf("%04o", info.Mode().Perm()),
	)

	return file, nil
}

// writeFileAtomic writes data to a temporary file and renames it to the target path.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	if path == "" {
		return errors.New("empty file path")
	}

	dir := filepath.Dir(path)
	base := filepath.Base(path)

	targetInfo, err := os.Lstat(path)
	if err == nil {
		if !targetInfo.Mode().IsRegular() {
			return fmt.Errorf("target is not a regular file: %s", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect target file %s: %w", path, err)
	}

	f, err := os.CreateTemp(dir, "."+base+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temporary file in %s: %w", dir, err)
	}

	tmp := f.Name()

	slog.Debug("temporary file created", "path", tmp)

	renamed := false
	defer func() {
		if renamed {
			return
		}

		if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
			slog.Warn("failed to remove temporary file",
				"path", tmp,
				"error", err,
			)
		}
	}()

	closeOnFailure := func(cause error) error {
		if closeErr := f.Close(); closeErr != nil {
			slog.Warn("failed to close temporary file",
				"path", tmp,
				"error", closeErr,
			)
			return errors.Join(cause, fmt.Errorf("close temporary file: %w", closeErr))
		}

		return cause
	}

	if err := f.Chmod(perm.Perm()); err != nil {
		return fmt.Errorf("set permissions on temporary file %s: %w", tmp, closeOnFailure(err))
	}

	n, err := f.Write(data)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	if err != nil {
		return fmt.Errorf("write temporary file %s: %w", tmp, closeOnFailure(err))
	}

	slog.Debug("temporary file written",
		"path", tmp,
		"bytes", n,
	)

	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync temporary file %s: %w", tmp, closeOnFailure(err))
	}

	if err := f.Close(); err != nil {
		return fmt.Errorf("close temporary file %s: %w", tmp, err)
	}

	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}

	renamed = true

	slog.Debug("atomic file write completed",
		"path", path,
		"bytes", n,
		"permissions", fmt.Sprintf("%04o", perm.Perm()),
	)

	return nil
}

// file creates a certificate directory and saves the certificate and private key.
func file(dir string, certPEM, keyPEM []byte) error {
	if len(certPEM) == 0 {
		return errors.New("empty certificate")
	}
	if len(keyPEM) == 0 {
		return errors.New("empty private key")
	}

	certDir, err := newDir(dir, 0o755)
	if err != nil {
		return fmt.Errorf("prepare certificate directory: %w", err)
	}

	pubPath := filepath.Join(certDir, "public.crt")
	keyPath := filepath.Join(certDir, "private.key")

	slog.Debug("saving certificate files",
		"certificate_path", pubPath,
		"private_key_path", keyPath,
	)

	// Write the private key first and the certificate last.
	// This orders the updates but does not make the pair transactional.
	if err := writeFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return fmt.Errorf("save private key: %w", err)
	}

	if err := writeFileAtomic(pubPath, certPEM, 0o644); err != nil {
		return fmt.Errorf("save certificate: %w", err)
	}

	slog.Debug("certificate files saved", "directory", certDir)

	return nil
}
