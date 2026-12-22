//go:build linux

// The termios ioctl requests on Linux (TODO #469); herradura_tty_unix.go uses them.
package main

import "syscall"

const (
	ioctlGetTermios = syscall.TCGETS
	ioctlSetTermios = syscall.TCSETS
)
