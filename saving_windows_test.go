package main

import (
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func TestShowNote(t *testing.T) {
	if err := showNote("Ayşe size 2 dosya göndermek istiyor"); err != nil {
		t.Error(err)
	}
}

func TestChooseFolder(t *testing.T) {
	const command, ok, cancel = 0x0111, 1, 2
	dir := t.TempDir()
	for _, press := range []uintptr{cancel, ok} {
		done := make(chan struct{})
		go func() { // press a button as soon as the window is there
			title, _ := syscall.UTF16PtrFromString("AllDrop test")
			for {
				select {
				case <-done:
					return
				case <-time.After(2 * time.Second):
				}
				if w, _, _ := user32.NewProc("FindWindowW").Call(0, uintptr(unsafe.Pointer(title))); w != 0 {
					user32.NewProc("PostMessageW").Call(w, command, press, 0)
				}
			}
		}()
		path, err := chooseFolder("AllDrop test", dir)
		close(done)
		if err != nil || (press == cancel) != (path == "") || path != "" && !sameFile(path, dir) {
			t.Errorf("button %d: %q, %v", press, path, err)
		}
	}
}
