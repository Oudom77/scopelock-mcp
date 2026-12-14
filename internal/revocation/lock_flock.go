//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package revocation

import (
	"os"
	"syscall"
)

// Lock a stable sibling because the state file itself is atomically replaced.
// Closing the descriptor releases the lock, even on process exit.
func lockUpdates(path string) (func(), error) {
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}
