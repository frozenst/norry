package pki

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
)

// saveCertAndKey creates a certificate directory and saves the certificate and private key.
func saveCertAndKey(dir string, certPEM, keyPEM []byte) error {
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

// returnMainDir Returns the directory mounted by Docker.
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
