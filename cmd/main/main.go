//go:build unix

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"log"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// This file has "//go:build unix", but Go ignores build constraints when you
// pass the file directly, like "go run ./cmd/main/main.go". So the program can still
// start on Windows, and we check the OS here to stop it with a clear message.
func init() {
	if runtime.GOOS == "windows" {
		log.Fatal("error: running on Windows is not supported")
	}
}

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

	f, err := os.OpenFile(pubPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(certPEM); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}

	k, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := k.Write(certPEM); err != nil {
		_ = k.Close()
		return err
	}
	if err := k.Close(); err != nil {
		return err
	}

	return nil
}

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
	fmt.Println("start")
	certPEM, keyPEM, err := genCert()
	if err != nil {
		slog.Error("failed create cert", "err", err)
		os.Exit(1)
	}
	if err := file(certPEM, keyPEM); err != nil {
		slog.Error("failed to prepare certificate files", "err", err)
		os.Exit(1)
	}

	fmt.Println("stop")
}
