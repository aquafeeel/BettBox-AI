//go:build !cgo

package main

import (
	"fmt"
	"os"
)

func main() {
	args := os.Args
	if len(args) <= 1 {
		fmt.Println("Arguments error")
		os.Exit(1)
	}
	if args[1] == "--managed-stdio" {
		startManagedStdio()
		return
	}
	startServer(args[1])
}
