//go:build darwin || freebsd || netbsd || openbsd || dragonfly

// The termios ioctl requests on macOS and the BSDs (TODO #469).
package main

import "syscall"

const (
	ioctlGetTermios = syscall.TIOCGETA
	ioctlSetTermios = syscall.TIOCSETA
)
