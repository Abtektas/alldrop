package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"unsafe"
)

var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	user32   = syscall.NewLazyDLL("user32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")

	hasConsole bool
)

// prepare reports whether AllDrop runs without a terminal. The Windows program
// has no console of its own, so that a double click shows only the page. Started
// from a terminal, it writes there.
func prepare() (windowed bool) {
	const parent = ^uintptr(0) // ATTACH_PARENT_PROCESS
	if syscall.Stdout != 0 && syscall.Stdout != syscall.InvalidHandle {
		hasConsole = true // the output goes to a file or another program
	}
	if ok, _, _ := kernel32.NewProc("AttachConsole").Call(parent); ok != 0 && !hasConsole {
		if out, err := os.OpenFile("CONOUT$", os.O_RDWR, 0); err == nil {
			os.Stdout, os.Stderr, hasConsole = out, out, true
		}
	}
	return !hasConsole
}

func notify(text string) {
	if hasConsole {
		fmt.Fprintln(os.Stderr, text)
		return
	}
	t, _ := syscall.UTF16PtrFromString(text)
	title, _ := syscall.UTF16PtrFromString("AllDrop")
	const topmost, warning = 0x40000, 0x30
	user32.NewProc("MessageBoxW").Call(0, uintptr(unsafe.Pointer(t)), uintptr(unsafe.Pointer(title)), topmost|warning)
}

// openBrowser shows the page in a window of its own, without tabs or address
// bar. Edge can do that and comes with Windows. Without it, the usual browser
// shows the page.
func openBrowser(link string) error {
	for _, root := range []string{"ProgramFiles(x86)", "ProgramFiles"} {
		edge := filepath.Join(os.Getenv(root), "Microsoft", "Edge", "Application", "msedge.exe")
		if _, err := os.Stat(edge); err != nil || !filepath.IsAbs(edge) {
			continue
		}
		cmd := exec.Command(edge, "--app="+link, "--window-size=760,900", "--no-first-run")
		if cmd.Start() == nil {
			go cmd.Wait()
			return nil
		}
	}
	verb, _ := syscall.UTF16PtrFromString("open")
	l, err := syscall.UTF16PtrFromString(link)
	if err != nil {
		return err
	}
	const show = 1
	if r, _, _ := shell32.NewProc("ShellExecuteW").Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(l)), 0, 0, show); r <= 32 {
		return errors.New("no browser")
	}
	return nil
}
