//go:build windows

// The output and strict-input openers on Windows (TODO #486), through the
// standard library's syscall package and advapi32 alone: no golang.org/x/sys.
// Windows has no mode bits, and NTFS has symbolic links and junctions, so the
// two Linux rules are kept with Win32 calls, as in the C, Python and Java CLIs:
//   - a NEW file gets a protected DACL with one entry, full access for the
//     current user's SID (SDDL D:P(A;;FA;;;<SID>)), set by CreateFile itself,
//     so no other account can read it at any moment; an existing file keeps
//     its ACL, as an existing file keeps its mode on Linux;
//   - the last component is opened with FILE_FLAG_OPEN_REPARSE_POINT, so a
//     link or junction there is opened ITSELF, never followed, and the handle
//     is judged: a reparse point is refused before a byte is truncated.
//
// kernel32 and advapi32 are KnownDLLs, so loading them by name cannot pick up
// a planted copy.
package main

import (
	"errors"
	"os"
	"syscall"
	"unsafe"
)

var (
	advapi32        = syscall.NewLazyDLL("advapi32.dll")
	procSddlToSD    = advapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	errReparsePoint = errors.New("is a reparse point")
)

// ownerOnlySA is the descriptor a new file is created with; free releases it.
// An error means nothing is created: fail closed, never a file with the ACL
// its directory passes down.
func ownerOnlySA() (sa *syscall.SecurityAttributes, free func(), err error) {
	tok, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return nil, nil, err
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return nil, nil, err
	}
	sid, err := tu.User.Sid.String()
	if err != nil {
		return nil, nil, err
	}
	sddl, err := syscall.UTF16PtrFromString("D:P(A;;FA;;;" + sid + ")")
	if err != nil {
		return nil, nil, err
	}
	var sd uintptr
	if r, _, e := procSddlToSD.Call(uintptr(unsafe.Pointer(sddl)), 1, uintptr(unsafe.Pointer(&sd)), 0); r == 0 {
		return nil, nil, e
	}
	sa = &syscall.SecurityAttributes{Length: uint32(unsafe.Sizeof(syscall.SecurityAttributes{})), SecurityDescriptor: sd}
	return sa, func() { syscall.LocalFree(syscall.Handle(sd)) }, nil
}

// openNoFollow opens p without following a reparse point as its last
// component, and refuses one (errReparsePoint) by the OPENED handle's
// attributes; a refusal at the open itself is worded the same when the name,
// not followed, is a reparse point (a junction is a directory, which
// CreateFile will not open as a file).
func openNoFollow(p string, write bool) (*os.File, error) {
	name, err := syscall.UTF16PtrFromString(p)
	if err != nil {
		return nil, err
	}
	access, disp := uint32(syscall.GENERIC_READ), uint32(syscall.OPEN_EXISTING)
	var sa *syscall.SecurityAttributes
	if write {
		// OPEN_ALWAYS, not CREATE_ALWAYS: nothing is truncated until the
		// handle has been judged (writeOutFile truncates).
		access, disp = syscall.GENERIC_WRITE, syscall.OPEN_ALWAYS
		var free func()
		if sa, free, err = ownerOnlySA(); err != nil {
			return nil, errors.New(p + ": cannot build an owner-only ACL; refusing to write")
		}
		defer free()
	}
	h, err := syscall.CreateFile(name, access, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, sa,
		disp, syscall.FILE_ATTRIBUTE_NORMAL|syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		if a, e := syscall.GetFileAttributes(name); e == nil && a&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return nil, errReparsePoint
		}
		return nil, &os.PathError{Op: "open", Path: p, Err: err}
	}
	if t, _ := syscall.GetFileType(h); t == syscall.FILE_TYPE_DISK {
		var bi syscall.ByHandleFileInformation
		if err := syscall.GetFileInformationByHandle(h, &bi); err != nil ||
			bi.FileAttributes&(syscall.FILE_ATTRIBUTE_REPARSE_POINT|syscall.FILE_ATTRIBUTE_DIRECTORY) != 0 {
			syscall.CloseHandle(h)
			return nil, errReparsePoint
		}
	}
	return os.NewFile(uintptr(h), p), nil
}

func openOutFile(p string) (*os.File, error) { return openNoFollow(p, true) }
func openInFile(p string) (*os.File, error)  { return openNoFollow(p, false) }
