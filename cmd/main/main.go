//go:build unix

package main

import (
	"errors"
	"fmt"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
)

// This file has "//go:build unix", but Go ignores build constraints when you
// pass the file directly, like "go run ./cmd/main/main.go". So the program can still
// start on Windows, and we check the OS here to stop it with a clear message.
func init() {
	if runtime.GOOS == "windows" {
		log.Fatal("error: running on Windows is not supported")
	}
}

func file() error {
	certDir, err := filepath.Abs("cert")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(certDir, 0o755); err != nil {
		return err
	}

	pubPath := filepath.Join(certDir, "public.crt")
	keyPath := filepath.Join(certDir, "private.key")

	pubFile, err := os.OpenFile(pubPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err == nil {
		_ = pubFile.Close()
	} else if !errors.Is(err, os.ErrExist) {
		return err
	}

	keyFile, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err == nil {
		_ = keyFile.Close()
	} else if !errors.Is(err, os.ErrExist) {
		return err
	}

	return nil
}

func main() {
	fmt.Println("start")

	if err := file(); err != nil {
		slog.Error("failed to prepare certificate files", "err", err)
		os.Exit(1)
	}
	fmt.Println("stop")
}
