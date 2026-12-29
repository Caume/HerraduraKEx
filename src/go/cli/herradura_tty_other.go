//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly || windows)

// No termios here (TODO #469): no shell, and a secret flag without a value is
// refused as off a terminal.  The rest of the CLI is unaffected.
package main

import "os"

const ttySupported = false

func isTerminal(*os.File) bool              { return false }
func termCols() int                         { return 80 }
func withEchoOff(read func())               { read() }
func rawMode() (func(), bool)               { return func() {}, false }
func onInterrupt(func()) func()             { return func() {} }
