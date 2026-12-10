//go:build unix

package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
)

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

func checkUser(euid int) error {
	if euid != 0 {
		return errors.New("must be run as root")
	}
	return nil
}

func main() {
	fmt.Println("start")

	// checking that the file is being run as root
	if err := checkUser(os.Geteuid()); err != nil {
		log.Fatal(err)
	}
	if err := file(); err != nil {
		log.Printf("error while creating file: %v", err)
		return
	}
	fmt.Println("stop")
}
