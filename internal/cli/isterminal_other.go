//go:build !linux && !darwin && !windows

package cli

func isTerminal(int) bool { return false }
