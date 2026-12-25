package main

import (
	"errors"
	"os"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

const documentsFolder = 0x05

// systemFolder asks Windows, because people and OneDrive move these folders.
func systemFolder(place string) string {
	if place == "desktop" {
		return folder(desktopFolder)
	}
	return folder(documentsFolder)
}

func chooseFolder(title, start string) (string, error) {
	openDialog := syscall.GUID{Data1: 0xDC1C5A9C, Data2: 0xE88A, Data3: 0x4DDE, Data4: [8]byte{0xA5, 0xA1, 0x60, 0xF8, 0x2A, 0x20, 0xAE, 0xF7}}
	iOpenDialog := syscall.GUID{Data1: 0xD57C7288, Data2: 0xD4AD, Data3: 0x4768, Data4: [8]byte{0xBE, 0x02, 0x9D, 0x96, 0x95, 0x32, 0xD9, 0x60}}
	iShellItem := syscall.GUID{Data1: 0x43826D1E, Data2: 0xE718, Data3: 0x42EE, Data4: [8]byte{0xBC, 0x55, 0xA1, 0xE2, 0x61, 0xC3, 0x7B, 0xFE}}
	const (
		inProcess = 1
		apartment = 2
		// Places in the lists of functions
		release                    = 2
		show, setOptions           = 3, 9
		setFolder, setTitle        = 12, 17
		getResult, getDisplayName  = 20, 5
		foldersOnly, realFilesOnly = 0x20, 0x40
		cancelled                  = hresult(0x800704C7)
	)
	filePath := uint32(0x80058000)
	text, err := syscall.UTF16PtrFromString(title)
	if err != nil {
		return "", err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if r, _, _ := ole32.NewProc("CoInitializeEx").Call(0, apartment); int32(r) >= 0 {
		defer ole32.NewProc("CoUninitialize").Call()
	}
	var dialog, item *comObject
	r, _, _ := ole32.NewProc("CoCreateInstance").Call(uintptr(unsafe.Pointer(&openDialog)), 0, inProcess,
		uintptr(unsafe.Pointer(&iOpenDialog)), uintptr(unsafe.Pointer(&dialog)))
	if int32(r) < 0 || dialog == nil {
		return "", hresult(r)
	}
	defer dialog.call(release)
	if err := errors.Join(dialog.call(setOptions, foldersOnly|realFilesOnly), dialog.call(setTitle, uintptr(unsafe.Pointer(text)))); err != nil {
		return "", err
	}
	if at, err := syscall.UTF16PtrFromString(start); err == nil && start != "" {
		var from *comObject
		shell32.NewProc("SHCreateItemFromParsingName").Call(uintptr(unsafe.Pointer(at)), 0, uintptr(unsafe.Pointer(&iShellItem)), uintptr(unsafe.Pointer(&from)))
		if from != nil {
			dialog.call(setFolder, uintptr(unsafe.Pointer(from)))
			from.call(release)
		}
	}
	// The person just clicked in the browser. Its window as the owner keeps this
	// one in front.
	owner, _, _ := user32.NewProc("GetForegroundWindow").Call()
	if err := dialog.call(show, owner); err == cancelled {
		return "", nil
	} else if err != nil {
		return "", err
	}
	if err := dialog.call(getResult, uintptr(unsafe.Pointer(&item))); err != nil {
		return "", err
	}
	defer item.call(release)
	var name *uint16
	if err := item.call(getDisplayName, uintptr(filePath), uintptr(unsafe.Pointer(&name))); err != nil {
		return "", err
	}
	defer ole32.NewProc("CoTaskMemFree").Call(uintptr(unsafe.Pointer(name)))
	var path []uint16
	for p := name; *p != 0; p = (*uint16)(unsafe.Add(unsafe.Pointer(p), 2)) {
		path = append(path, *p)
	}
	return syscall.UTF16ToString(path), nil
}

func openFolder(path string) error {
	verb, _ := syscall.UTF16PtrFromString("explore")
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	const show = 1
	if r, _, _ := shell32.NewProc("ShellExecuteW").Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(p)), 0, 0, show); r <= 32 {
		return errors.New("the folder did not open")
	}
	return nil
}

// markDownloaded adds the mark that browsers add. Only some disks can hold it.
func markDownloaded(path string) {
	os.WriteFile(path+":Zone.Identifier", []byte("[ZoneTransfer]\r\nZoneId=3\r\n"), 0o666)
}

// noteIcon is Windows's NOTIFYICONDATAW.
type noteIcon struct {
	size            uint32
	window          uintptr
	id, flags, call uint32
	icon            uintptr
	tip             [128]uint16
	state, mask     uint32
	info            [256]uint16
	version         uint32
	title           [64]uint16
	infoFlags       uint32
	guid            syscall.GUID
	balloon         uintptr
}

// showNote needs an icon next to the clock for as long as the note is shown.
func showNote(text string) error {
	const (
		add, remove                 = 0, 2
		withIcon, withTip, withInfo = 0x02, 0x04, 0x10
		messagesOnly                = ^uintptr(2) // HWND_MESSAGE
		information                 = 32516
	)
	shown := make(chan error, 1)
	go func() {
		runtime.LockOSThread() // a window belongs to its thread
		defer runtime.UnlockOSThread()
		class, _ := syscall.UTF16PtrFromString("STATIC")
		window, _, err := user32.NewProc("CreateWindowExW").Call(0, uintptr(unsafe.Pointer(class)), 0, 0, 0, 0, 0, 0, messagesOnly, 0, 0, 0)
		if window == 0 {
			shown <- err
			return
		}
		defer user32.NewProc("DestroyWindow").Call(window)
		note := noteIcon{window: window, id: 1, flags: withIcon | withTip | withInfo}
		note.size = uint32(unsafe.Sizeof(note))
		note.icon = ownIcon()
		if note.icon == 0 {
			note.icon, _, _ = user32.NewProc("LoadIconW").Call(0, information)
		} else {
			defer user32.NewProc("DestroyIcon").Call(note.icon)
		}
		put := func(to []uint16, s string) {
			u, _ := syscall.UTF16FromString(s)
			copy(to[:len(to)-1], u)
		}
		put(note.tip[:], "AllDrop")
		put(note.title[:], "AllDrop")
		put(note.info[:], text)
		notifyIcon := shell32.NewProc("Shell_NotifyIconW")
		if ok, _, _ := notifyIcon.Call(add, uintptr(unsafe.Pointer(&note))); ok == 0 {
			shown <- errors.New("Windows did not show it")
			return
		}
		shown <- nil
		time.Sleep(15 * time.Second)
		notifyIcon.Call(remove, uintptr(unsafe.Pointer(&note)))
	}()
	return <-shown
}

func ownIcon() (icon uintptr) {
	path, err := os.Executable()
	if err != nil {
		return 0
	}
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0
	}
	shell32.NewProc("ExtractIconExW").Call(uintptr(unsafe.Pointer(p)), 0, uintptr(unsafe.Pointer(&icon)), 0, 1)
	return icon
}
