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

// not called yet
func file(certPEM []byte, keyPEM []byte) error {
	certDir, err := filepath.Abs("cert")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(certDir, 0o755); err != nil {
		return err
	}

	pubPath := filepath.Join(certDir, "public.crt")
	keyPath := filepath.Join(certDir, "private.key")

	keyEmpty, err := isEmpty(keyPath)
	if err != nil {
		return err
	}
	crtEmpty, err := isEmpty(pubPath)
	if err != nil {
		return err
	}

	// both files exist: keep the current CA
	if !keyEmpty && !crtEmpty {
		return nil
	}
	// only one of them exists: don't overwrite anything
	if keyEmpty != crtEmpty {
		return errors.New("broken CA: only one of public.crt / private.key exists")
	}

	if err := os.WriteFile(pubPath, certPEM, 0o644); err != nil {
		return err
	}
	return os.WriteFile(keyPath, keyPEM, 0o600) // keyPEM, not certPEM
}

// not called yet
func genCert() ([]byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{Organization: []string{"Norry"}, CommonName: "Norry Root CA"},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            1,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}
