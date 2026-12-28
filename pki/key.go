// This file is intended for generating a root certificate.

package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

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

// newSerial Generates a certificate serial number.
func newSerial() (*big.Int, error) {
	// random 128-bit number
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("generate serial number: %w", err)
	}
	return n, nil
}

// rootCert Сreates the root certificate once and saves it to <data dir>/cert/root.
func rootCert() error {
	mainDir, err := returnMainDir()
	if err != nil {
		return err
	}
	dir := filepath.Join(mainDir, "cert", "root")
	slog.Debug("checking root certificate", "dir", dir)

	// never overwrite an existing root
	_, keyErr := os.Stat(filepath.Join(dir, "private.key"))
	_, crtErr := os.Stat(filepath.Join(dir, "public.crt"))

	if keyErr == nil && crtErr == nil {
		slog.Debug("root certificate already exists, skipping", "dir", dir)
		return nil // already created
	}
	if !errors.Is(keyErr, os.ErrNotExist) || !errors.Is(crtErr, os.ErrNotExist) {
		return fmt.Errorf("incomplete or unreadable root in %s", dir)
	}

	slog.Debug("generating new root key", "curve", "P-256")
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate root key: %w", err)
	}
	serial, err := newSerial()
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "norry Root CA"},
		NotBefore:    time.Now().Add(-5 * time.Minute),
		NotAfter:     time.Now().AddDate(10, 0, 0),

		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,

		MaxPathLen:     0,
		MaxPathLenZero: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		return fmt.Errorf("create root certificate: %w", err)
	}

	slog.Debug("root certificate created",
		"common_name", tmpl.Subject.CommonName,
		"not_after", tmpl.NotAfter.Format(time.RFC3339),
		"serial", tmpl.SerialNumber.Text(16),
	)
	// TODO: encrypt the private key before saving it
	keyDER, err := x509.MarshalPKCS8PrivateKey(rootKey)
	if err != nil {
		return fmt.Errorf("marshal root key: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	return file(dir, certPEM, keyPEM)
}
