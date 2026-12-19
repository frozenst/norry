//go:build unix

package main

import (
	"log"
	"runtime"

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

func main() {
	server.Start()
}
