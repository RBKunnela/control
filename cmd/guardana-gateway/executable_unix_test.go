//go:build unix

package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// writeExecutable writes a program for a test to run, mode 0700.
func writeExecutable(t *testing.T, path, content string) {
	t.Helper()
	if err := writeExecutableFile(path, content); err != nil {
		t.Fatalf("writing %s: %v", path, err)
	}
}

// writeExecutableFile holds syscall.ForkLock from open to close: a child
// forked by another goroutine while the file is open for writing would
// inherit the descriptor, and exec of the file would fail with ETXTBSY.
func writeExecutableFile(path, content string) error {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	return os.WriteFile(path, []byte(content), 0o700) //nolint:gosec // G306: a program the test runs
}

// TestWriteExecutableWaitsOutAFork: no file is written while a fork holds
// syscall.ForkLock, and once it is released the file is written whole.
func TestWriteExecutableWaitsOutAFork(t *testing.T) {
	path := filepath.Join(t.TempDir(), "program")
	const content = "#!/bin/sh\nexit 0\n"
	done := make(chan error, 1)
	syscall.ForkLock.Lock()
	go func() { done <- writeExecutableFile(path, content) }()
	time.Sleep(100 * time.Millisecond)
	_, during := os.Lstat(path)
	syscall.ForkLock.Unlock()
	if !errors.Is(during, fs.ErrNotExist) {
		t.Fatalf("the file was written while a fork held the lock: %v", during)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the test's own temporary file
	if err != nil || string(raw) != content {
		t.Fatalf("the file holds %q (%v), want %q", raw, err, content)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode() != 0o700 {
		t.Fatalf("the file's mode is %v, want 0700", info.Mode())
	}
}
