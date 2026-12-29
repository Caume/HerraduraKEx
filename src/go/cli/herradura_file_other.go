//go:build !windows

// The output and strict-input openers off Windows (TODO #486): plain os calls,
// with writeOutFile and openReadRegular doing the link checks.
package main

import (
	"errors"
	"os"
)

// errReparsePoint is returned only on Windows; here no opener returns it.
var errReparsePoint = errors.New("is a reparse point")

// openOutFile opens an output without truncating it; a new file is 0600.
func openOutFile(p string) (*os.File, error) {
	return os.OpenFile(p, os.O_WRONLY|os.O_CREATE, 0600)
}

// openInFile opens a strict reader's input (the one-time state, the threshold
// nonce); openReadRegular then judges what it opened.
func openInFile(p string) (*os.File, error) { return os.Open(p) }
