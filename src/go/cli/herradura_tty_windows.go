//go:build windows

// The Windows console, for the typed secrets (TODO #486): echo off through
// SetConsoleMode, with the stdlib syscall package and kernel32 alone.  There
// is no raw mode here, so no interactive shell (ttySupported is false).
package main

import (
	"os"
	"os/signal"
	"syscall"
)

const ttySupported = false

const enableEchoInput = 0x0004

var procSetConsoleMode = syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleMode")

// isTerminal: a console is what GetConsoleMode accepts (the NUL device and
// pipes are not).
func isTerminal(f *os.File) bool {
	var m uint32
	return syscall.GetConsoleMode(syscall.Handle(f.Fd()), &m) == nil
}

func termCols() int             { return 80 }
func rawMode() (func(), bool)   { return func() {}, false }
func onInterrupt(func()) func() { return func() {} }

// withEchoOff runs read with the console's echo off, and puts the mode back
// on return and on Ctrl-C / Ctrl-Break, which then end the program.
func withEchoOff(read func()) {
	h := syscall.Handle(os.Stdin.Fd())
	var saved uint32
	if syscall.GetConsoleMode(h, &saved) != nil {
		read()
		return
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	done := make(chan struct{})
	go func() {
		select {
		case <-sig:
			procSetConsoleMode.Call(uintptr(h), uintptr(saved))
			os.Stderr.WriteString("\n")
			os.Exit(130)
		case <-done:
		}
	}()
	procSetConsoleMode.Call(uintptr(h), uintptr(saved&^enableEchoInput))
	read()
	procSetConsoleMode.Call(uintptr(h), uintptr(saved))
	signal.Stop(sig)
	close(done)
}
