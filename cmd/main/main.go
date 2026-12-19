//go:build unix

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/frozenst/norry/server"
)

// This file has "//go:build unix", but Go ignores build constraints when you
// pass the file directly, like "go run ./cmd/main/main.go". So the program can still
// start on Windows, and we check the OS here to stop it with a clear message.
func init() {
	if runtime.GOOS == "windows" {
		log.Fatal("error: running on Windows is not supported")
	}
}

func isEmpty(path string) (bool, error) {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, err // e.g. permission denied
	}
	return info.Size() == 0, nil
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

func main() {
	server.Start()
	// temporarily hidden due to non-use
	//
	/* 	certPEM, keyPEM, err := genCert()
	   	if err != nil {
	   		slog.Error("failed create cert", "err", err)
	   		os.Exit(1)
	   	}
	   	if err := file(certPEM, keyPEM); err != nil {
	   		slog.Error("failed to prepare certificate files", "err", err)
	   		os.Exit(1)
	   	}
	*/
}
