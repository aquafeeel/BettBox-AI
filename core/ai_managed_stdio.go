//go:build !cgo

package main

import (
	"github.com/sirupsen/logrus"
	"io"
	"os"
)

// Private inherited handles keep management separate from proxy traffic.
type managedStdio struct {
	io.Reader
	io.Writer
}

func (managedStdio) Close() error { return nil }

func startManagedStdio() {
	output := os.Stdout
	os.Stdout = os.Stderr
	logrus.SetOutput(os.Stderr)
	managedMode = true
	conn = managedStdio{os.Stdin, output}
	serveFrames()
}
