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

// withEchoOff runs read with the terminal's echo off, and puts it back even
// when SIGINT or SIGTERM arrives in between (then dies of that signal).
func withEchoOff(read func()) {
	saved, ok := tcget(0)
	if !ok {
		read()
		return
	}
	t := *saved
	t.Lflag &^= syscall.ECHO
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		select {
		case s := <-sig:
			tcset(0, saved)
			os.Stderr.WriteString("\n")
			signal.Reset(s)
			syscall.Kill(os.Getpid(), s.(syscall.Signal))
		case <-done:
		}
	}()
	tcset(0, &t)
	read()
	tcset(0, saved)
	close(done)
	signal.Stop(sig)
}

// rawMode switches fd 0 to byte-at-a-time input with echo and signals off; the
// returned function restores the saved state.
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
	tcset(0, &t)
	return func() { tcset(0, saved) }, true
}

// ignoreInterrupt: the shell ignores SIGINT while a child runs (the child,
// in the same process group, takes it); the returned function undoes that.
func ignoreInterrupt() func() {
	signal.Ignore(syscall.SIGINT)
	return func() { signal.Reset(syscall.SIGINT) }
}

func waitSignal(ps *os.ProcessState) (int, bool) {
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return int(ws.Signal()), true
	}
	return 0, false
}

const sigintNumber = int(syscall.SIGINT)
