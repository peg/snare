package cli

import (
	"os"
	"syscall"
)

func isTerminal(fd int) bool {
	var mode uint32
	// Git Bash (mintty) gives programs a pipe, not a console.
	return syscall.GetConsoleMode(syscall.Handle(fd), &mode) == nil || os.Getenv("MSYSTEM") != ""
}
