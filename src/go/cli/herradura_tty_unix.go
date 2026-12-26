//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

// The terminal, through the stdlib syscall package alone (TODO #469): no
// golang.org/x/term.  Used by the one-shot secret prompts and the shell.
package main

import (
	"os"
	"os/signal"
	"syscall"
	"unsafe"
)

const ttySupported = true

func tcget(fd int) (*syscall.Termios, bool) {
	var t syscall.Termios
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(ioctlGetTermios),
		uintptr(unsafe.Pointer(&t)))
	return &t, e == 0
}

func tcset(fd int, t *syscall.Termios) {
	syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(ioctlSetTermios),
		uintptr(unsafe.Pointer(t)))
}

// isTerminal: a terminal answers the termios request; /dev/null, a pipe or a
// file do not (os.ModeCharDevice would call /dev/null a terminal).
func isTerminal(f *os.File) bool {
	_, ok := tcget(int(f.Fd()))
	return ok
}

func termCols() int {
	var ws struct{ row, col, x, y uint16 }
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, os.Stdout.Fd(), uintptr(syscall.TIOCGWINSZ),
		uintptr(unsafe.Pointer(&ws)))
	if e != 0 || ws.col == 0 {
		return 80
	}
	return int(ws.col)
}

// restoreOnSignal: until the returned stop is called, any of sigs puts the
// terminal back to saved and then dies of that signal (TODO #480: a shell or
// a prompt killed by kill, a closing pane or a timeout must not leave the
// terminal raw or with echo off).  newline ends the half-typed line first.
// SIGQUIT re-raised meets the Go runtime's own SIGQUIT exit (a dump, status 2).
func restoreOnSignal(saved *syscall.Termios, newline bool, sigs ...os.Signal) (stop func()) {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, sigs...)
	done := make(chan struct{})
	go func() {
		select {
		case s := <-sig:
			tcset(0, saved)
			if newline {
				os.Stderr.WriteString("\n")
			}
			signal.Reset(s)
			syscall.Kill(os.Getpid(), s.(syscall.Signal))
		case <-done:
		}
	}()
	return func() { signal.Stop(sig); close(done) }
}

// The signals that end a program and that a terminal-changing read traps.
var ttyExitSignals = []os.Signal{syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT}

// withEchoOff runs read with the terminal's echo off, and puts it back even
// when SIGINT, SIGTERM, SIGHUP or SIGQUIT arrives in between (then dies of
// that signal).
func withEchoOff(read func()) {
	saved, ok := tcget(0)
	if !ok {
		read()
		return
	}
	t := *saved
	t.Lflag &^= syscall.ECHO
	stop := restoreOnSignal(saved, true, append([]os.Signal{syscall.SIGINT}, ttyExitSignals...)...)
	tcset(0, &t)
	read()
	tcset(0, saved)
	stop()
}

// rawMode switches fd 0 to byte-at-a-time input with echo and signals off; the
// returned function restores the saved state.  Until then SIGTERM, SIGHUP or
// SIGQUIT restores it too, and the program dies of the signal (TODO #480).
func rawMode() (restore func(), ok bool) {
	saved, ok := tcget(0)
	if !ok {
		return func() {}, false
	}
	t := *saved
	t.Lflag &^= syscall.ICANON | syscall.ECHO | syscall.ISIG | syscall.IEXTEN
	t.Iflag &^= syscall.IXON | syscall.ICRNL
	t.Cc[syscall.VMIN] = 1
	t.Cc[syscall.VTIME] = 0
	stop := restoreOnSignal(saved, false, ttyExitSignals...)
	tcset(0, &t)
	return func() { tcset(0, saved); stop() }, true
}

// onInterrupt runs f if SIGINT arrives before the returned stop is called:
// the shell's handler for Ctrl-C during an in-process action, which Go cannot
// cancel mid-run (TODO #471).
func onInterrupt(f func()) (stop func()) {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT)
	done := make(chan struct{})
	go func() {
		select {
		case <-sig:
			f()
		case <-done:
		}
	}()
	return func() { signal.Stop(sig); close(done) }
}
