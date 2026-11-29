//go:build !unix

package state

import "io/fs"

const checkPerm = false

func ownedByMe(fs.FileInfo) bool { return true }
