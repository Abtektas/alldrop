package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"
)

var (
	advapi32 = syscall.NewLazyDLL("advapi32.dll")
	ole32    = syscall.NewLazyDLL("ole32.dll")
)

// menuKey adds an entry to the menu of every file, for this user only.
const menuKey = `Software\Classes\*\shell\AllDrop`

func installed() string {
	dir, err := os.UserCacheDir() // %LocalAppData%
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "AllDrop", "AllDrop.exe")
}

func copyProgram(to string) error { return copyFile(to) }

func runsFrom(copy string) bool {
	path, err := os.Executable()
	return err == nil && sameFile(path, copy)
}

// links are the icons: on the desktop and in the start menu. Files dropped on
// the first one are sent, too.
func links() (paths []string) {
	for _, id := range []uintptr{programsFolder, desktopFolder} {
		if dir := folder(id); dir != "" {
			paths = append(paths, filepath.Join(dir, "AllDrop.lnk"))
		}
	}
	return paths
}

const programsFolder, desktopFolder = 0x02, 0x10

func folder(id uintptr) string {
	buf := make([]uint16, syscall.MAX_PATH)
	if r, _, _ := shell32.NewProc("SHGetFolderPathW").Call(0, id, 0, 0, uintptr(unsafe.Pointer(&buf[0]))); r != 0 {
		return ""
	}
	return syscall.UTF16ToString(buf)
}

func personIconPath(label string) string {
	dir := folder(desktopFolder)
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, label+".lnk")
}

// makePersonIcon relies on Windows, which adds the paths of dropped files to
// the arguments.
func makePersonIcon(path, to string) error {
	return createLink(path, installed(), "-to "+syscall.EscapeArg(to)+" --")
}

// runKey lists what starts when this user signs in.
const runKey = `Software\Microsoft\Windows\CurrentVersion\Run`

func hasAutostart() bool {
	path, _ := syscall.UTF16PtrFromString(runKey)
	name, _ := syscall.UTF16PtrFromString("AllDrop")
	var key syscall.Handle
	if syscall.RegOpenKeyEx(syscall.HKEY_CURRENT_USER, path, 0, syscall.KEY_READ, &key) != nil {
		return false
	}
	defer syscall.RegCloseKey(key)
	return syscall.RegQueryValueEx(key, name, nil, nil, nil, nil) == nil
}

func addAutostart() error { return setValue(runKey, "AllDrop", `"`+installed()+`" -background`) }

func removeAutostart() error {
	path, _ := syscall.UTF16PtrFromString(runKey)
	name, _ := syscall.UTF16PtrFromString("AllDrop")
	r, _, _ := advapi32.NewProc("RegDeleteKeyValueW").Call(uintptr(syscall.HKEY_CURRENT_USER), uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(name)))
	if e := syscall.Errno(r); e != 0 && e != syscall.ERROR_FILE_NOT_FOUND {
		return e
	}
	return nil
}

func hasShortcuts() bool {
	path, _ := syscall.UTF16PtrFromString(menuKey)
	var key syscall.Handle
	if syscall.RegOpenKeyEx(syscall.HKEY_CURRENT_USER, path, 0, syscall.KEY_READ, &key) != nil {
		return false
	}
	syscall.RegCloseKey(key)
	return true
}

func addShortcuts(text string) error {
	path := installed()
	err := errors.Join(
		setValue(menuKey, "", text),
		setValue(menuKey, "Icon", `"`+path+`"`),
		setValue(menuKey, "MultiSelectModel", "Player"), // otherwise the entry is missing for more than 15 files
		setValue(menuKey+`\command`, "", `"`+path+`" -- "%1"`))
	for _, link := range links() {
		err = errors.Join(err, createLink(link, path, ""))
	}
	return err
}

func removeShortcuts() error {
	key, _ := syscall.UTF16PtrFromString(menuKey)
	var errs []error
	r, _, _ := advapi32.NewProc("RegDeleteTreeW").Call(uintptr(syscall.HKEY_CURRENT_USER), uintptr(unsafe.Pointer(key)))
	if e := syscall.Errno(r); e != 0 && e != syscall.ERROR_FILE_NOT_FOUND {
		errs = append(errs, e)
	}
	for _, link := range links() {
		if err := os.Remove(link); err != nil && !os.IsNotExist(err) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// setValue writes a text to the registry, and makes the key if necessary.
func setValue(key, name, value string) error {
	k, _ := syscall.UTF16PtrFromString(key)
	n, _ := syscall.UTF16PtrFromString(name)
	v, err := syscall.UTF16FromString(value)
	if err != nil {
		return err
	}
	r, _, _ := advapi32.NewProc("RegSetKeyValueW").Call(uintptr(syscall.HKEY_CURRENT_USER), uintptr(unsafe.Pointer(k)),
		uintptr(unsafe.Pointer(n)), syscall.REG_SZ, uintptr(unsafe.Pointer(&v[0])), uintptr(2*len(v)))
	if r != 0 {
		return syscall.Errno(r)
	}
	return nil
}

// comObject is an object of Windows; its first field lists its functions.
type comObject struct{ functions *[32]uintptr }

// The next line keeps what the arguments point to in its place.
//
//go:uintptrescapes
func (o *comObject) call(function int, args ...uintptr) error {
	r, _, _ := syscall.SyscallN(o.functions[function], append([]uintptr{uintptr(unsafe.Pointer(o))}, args...)...)
	if int32(r) < 0 {
		return hresult(r)
	}
	return nil
}

type hresult uint32

func (h hresult) Error() string { return fmt.Sprintf("Windows error %#x", uint32(h)) }

// createLink makes an icon that starts a program.
func createLink(link, program, arguments string) error {
	shellLink := syscall.GUID{Data1: 0x00021401, Data4: [8]byte{0xC0, 7: 0x46}}
	iShellLink := syscall.GUID{Data1: 0x000214F9, Data4: [8]byte{0xC0, 7: 0x46}}
	iPersistFile := syscall.GUID{Data1: 0x0000010B, Data4: [8]byte{0xC0, 7: 0x46}}
	const (
		inProcess = 1
		apartment = 2
		// Places in the lists of functions
		queryInterface, release = 0, 2
		setArguments            = 11
		setPath, save           = 20, 6
	)
	to, err := syscall.UTF16PtrFromString(link)
	if err != nil {
		return err
	}
	from, err := syscall.UTF16PtrFromString(program)
	if err != nil {
		return err
	}
	args, err := syscall.UTF16PtrFromString(arguments)
	if err != nil {
		return err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if r, _, _ := ole32.NewProc("CoInitializeEx").Call(0, apartment); int32(r) >= 0 {
		defer ole32.NewProc("CoUninitialize").Call()
	}
	var l, f *comObject
	r, _, _ := ole32.NewProc("CoCreateInstance").Call(uintptr(unsafe.Pointer(&shellLink)), 0, inProcess,
		uintptr(unsafe.Pointer(&iShellLink)), uintptr(unsafe.Pointer(&l)))
	if int32(r) < 0 || l == nil {
		return fmt.Errorf("Windows error %#x", uint32(r))
	}
	defer l.call(release)
	if err := l.call(setPath, uintptr(unsafe.Pointer(from))); err != nil {
		return err
	}
	if err := l.call(setArguments, uintptr(unsafe.Pointer(args))); err != nil {
		return err
	}
	if err := l.call(queryInterface, uintptr(unsafe.Pointer(&iPersistFile)), uintptr(unsafe.Pointer(&f))); err != nil {
		return err
	}
	defer f.call(release)
	return f.call(save, uintptr(unsafe.Pointer(to)), 1)
}
