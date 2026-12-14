//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly

package revocation

import (
	"os"
	"time"
)

// Where flock is unavailable, fail closed if the exclusive directory stays
// busy, including after an interrupted update.
func lockUpdates(path string) (func(), error) {
	dir := path + ".updating"
	deadline := time.Now().Add(2 * time.Second)
	for {
		err := os.Mkdir(dir, 0700)
		if err == nil {
			return func() { _ = os.Remove(dir) }, nil
		}
		if !os.IsExist(err) || time.Now().After(deadline) {
			return nil, err
		}
		time.Sleep(10 * time.Millisecond)
	}
}
