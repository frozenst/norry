package pki

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewSerial(t *testing.T) {
	first, err := newSerial()
	require.NoError(t, err)
	second, err := newSerial()
	require.NoError(t, err)

	require.NotNil(t, first)
	require.NotNil(t, second)

	assert.True(t, first.Sign() >= 0, "serial number must be non-negative")
	assert.LessOrEqual(t, first.BitLen(), 128, "serial number must not exceed 128 bits")
	assert.NotZero(t, first.Cmp(second), "serial numbers should be unique")
}

func TestRootCert_Creates(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("NORRY_DATA_DIR", tmp)

	require.NoError(t, rootCert())

	dir := filepath.Join(tmp, "cert", "root")
	certPath := filepath.Join(dir, "public.crt")
	keyPath := filepath.Join(dir, "private.key")

	info, err := os.Stat(keyPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	// also checks that the key matches the certificate
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(pair.Certificate[0])
	require.NoError(t, err)

	assert.True(t, cert.IsCA)
	assert.Equal(t, "norry Root CA", cert.Subject.CommonName)
	assert.NoError(t, cert.CheckSignatureFrom(cert), "must be self-signed")
}

func TestRootCert_DoesNotOverwrite(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("NORRY_DATA_DIR", tmp)
	certPath := filepath.Join(tmp, "cert", "root", "public.crt")

	require.NoError(t, rootCert())
	before, err := os.ReadFile(certPath)
	require.NoError(t, err)

	require.NoError(t, rootCert())
	after, err := os.ReadFile(certPath)
	require.NoError(t, err)

	assert.Equal(t, before, after)
}

func TestRootCert_Incomplete(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("NORRY_DATA_DIR", tmp)

	dir := filepath.Join(tmp, "cert", "root")
	require.NoError(t, os.MkdirAll(dir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "private.key"), []byte("old"), 0o600))

	assert.Error(t, rootCert())
	assert.NoFileExists(t, filepath.Join(dir, "public.crt"))
}

func TestRootCert_NoDataDir(t *testing.T) {
	t.Setenv("NORRY_DATA_DIR", "")

	assert.Error(t, rootCert())
}
