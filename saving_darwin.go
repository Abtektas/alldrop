package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// systemFolder needs no question to macOS: it shows these folders in the
// person's language, but on the disk they always have these names.
func systemFolder(place string) string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	if place == "desktop" {
		return filepath.Join(home, "Desktop")
	}
	return filepath.Join(home, "Documents")
}

func chooseFolder(title, start string) (string, error) {
	at := ""
	if start != "" {
		at = " default location (POSIX file " + quoted(start) + ")"
	}
	out, err := script("try\nactivate\nreturn POSIX path of (choose folder with prompt " + quoted(title) + at +
		")\non error number -128\nreturn \"\"\nend try").Output()
	if err != nil {
		return "", err
	}
	path := strings.TrimSuffix(string(out), "\n")
	if path == "" {
		return "", nil
	}
	return filepath.Clean(path), nil
}

func openFolder(path string) error { return exec.Command("/usr/bin/open", path).Run() }

// markDownloaded adds the mark that browsers add.
func markDownloaded(path string) {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return
	}
	name, _ := syscall.BytePtrFromString("com.apple.quarantine")
	value := []byte(fmt.Sprintf("0081;%08x;AllDrop;", time.Now().Unix()))
	syscall.Syscall6(syscall.SYS_SETXATTR, uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(name)),
		uintptr(unsafe.Pointer(&value[0])), uintptr(len(value)), 0, 0)
}

func showNote(text string) error {
	return script("display notification " + quoted(text) + ` with title "AllDrop"`).Run()
}
