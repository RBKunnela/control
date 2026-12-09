//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package notify

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"slices"
	"syscall"
	"time"
)

// supported is true where the state can be judged and held and a program's
// group killed.
const supported = true

// openFlags keep an open from following a link at a file's name and from
// waiting on a named pipe before its type is judged.
const openFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

// lock takes an exclusive lock on the open lock file. Closing the file
// releases it, and the kernel drops it when the process dies, so a run that
// crashed leaves nothing behind that refuses the next one.
func lock(f *os.File) error {
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return ErrLocked
		}
		return fmt.Errorf("locking the state: %w", err)
	}
	return nil
}

// ownGroup starts cmd as the leader of a process group of its own and makes
// its cancellation kill that whole group at the timeout; endGroup kills what
// is left of the group once the program has exited.
func ownGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
}

// killGroup sends endGroup's signal; a test replaces it.
var killGroup = func(pgid int) error { return syscall.Kill(-pgid, syscall.SIGKILL) }

// groupSettle bounds how long endGroup asks again while the group is refused
// with EPERM. On a loaded darwin kernel a leader just reaped can stay in its
// group for a moment with no credentials to check, which is answered EPERM
// though the group is the program's alone; a process of another account in
// the group answers EPERM for good.
const groupSettle = time.Second

// endGroup kills the process group of a program that was started, so no
// child of it outlives its delivery. A group with no process left is ESRCH.
func endGroup(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return nil
	}
	deadline := time.Now().Add(groupSettle)
	for pause := time.Millisecond; ; pause = min(2*pause, 100*time.Millisecond) {
		err := killGroup(cmd.Process.Pid)
		switch {
		case err == nil, errors.Is(err, syscall.ESRCH):
			return nil
		case !errors.Is(err, syscall.EPERM) || time.Now().After(deadline):
			return fmt.Errorf("killing the program's process group: %w", err)
		}
		time.Sleep(pause)
	}
}

// accessWrite is access(2)'s W_OK, the same bit on every platform here.
const accessWrite = 0x2

// writableHere reports whether this process's account may write the entry
// at path, which info describes: root, the owner, who may change the mode,
// a group of this account where the mode lets the group write, anyone where
// it lets others write, or whatever access(2) grants beyond the mode bits.
func writableHere(path string, info fs.FileInfo) (bool, error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false, ErrUnsupported
	}
	euid := os.Geteuid()
	if euid == 0 || int64(st.Uid) == int64(euid) || info.Mode().Perm()&0o002 != 0 {
		return true, nil
	}
	if info.Mode().Perm()&0o020 != 0 {
		groups, err := os.Getgroups()
		if err != nil {
			return false, err
		}
		if int64(st.Gid) == int64(os.Getegid()) || slices.Contains(groups, int(st.Gid)) {
			return true, nil
		}
	}
	err := syscall.Access(path, accessWrite)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM), errors.Is(err, syscall.EROFS):
		return false, nil
	}
	return false, err
}
