//go:build unix

package state

import (
	"io/fs"
	"os"
	"syscall"
)

const checkPerm = true

func ownedByMe(fi fs.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid()
}
