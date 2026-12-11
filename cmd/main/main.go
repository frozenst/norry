//go:build unix

package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
)

func init() {
	if runtime.GOOS == "windows" {
		log.Fatal("error: running on Windows is not supported")
	}
	if os.Geteuid() != 0 {
		log.Fatal("error: must be run as root")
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
		log.Printf("error while creating file: %v", err)
		return
	}
	fmt.Println("stop")
}
