//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package runs

import (
	"errors"
	"syscall"
)

// writeOK is access(2)'s W_OK, which every unix spells 2.
const writeOK = 0x2

// mayWrite asks the kernel whether this process may make a file in the
// directory at name. access(2) answers for the real ids, so a process whose
// effective ids differ is refused rather than answered for another account.
func mayWrite(name string) error {
	if syscall.Getuid() != syscall.Geteuid() || syscall.Getgid() != syscall.Getegid() {
		return errors.New("the real and effective ids differ, and access(2) answers for the real ones")
	}
	return syscall.Access(name, writeOK)
}
