// this file contains helpers for safe file system operations

package pki

import (
	"errors"
	"fmt"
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

	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("write temporary file %s: %w", tmp, closeOnFailure(err))
	}

	slog.Debug("temporary file written",
		"path", tmp,
		"bytes", len(data),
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
		"bytes", len(data),
		"permissions", fmt.Sprintf("%04o", perm.Perm()),
	)

	return nil
}

// mainDir Returns the directory mounted by Docker.
func returnMainDir() (string, error) {
	dataDir := os.Getenv("NORRY_DATA_DIR")

	if dataDir == "" {
		return "", fmt.Errorf("NORRY_DATA_DIR is not set")
	}

	dataDir, err := filepath.Abs(dataDir)

	slog.Debug("resolved directory path", "path", dataDir)

	if err != nil {
		return "", fmt.Errorf("resolve data directory: %w", err)
	}

	return dataDir, nil
}
