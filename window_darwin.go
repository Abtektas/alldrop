package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

// inApp is set for the copy that AllDrop.app leaves running.
const inApp = "ALLDROP_IN_APP"

// prepare reports whether AllDrop runs without a terminal. macOS does not start
// an app again while it runs, so a second double click would not bring the page
// back. That is why AllDrop.app starts a copy in the background and ends.
func prepare() (windowed bool) {
	if os.Getenv(inApp) != "" {
		return true
	}
	path, err := os.Executable()
	if err != nil || !strings.Contains(path, ".app/Contents/MacOS/") || len(os.Args) > 1 {
		return false
	}
	cmd := exec.Command(path)
	cmd.Env = append(os.Environ(), inApp+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if cmd.Start() != nil {
		return true // carry on here instead
	}
	os.Exit(0)
	return
}

func notify(text string) {
	fmt.Fprintln(os.Stderr, text)
	if os.Getenv(inApp) == "" {
		return
	}
	// The text goes in as an argument of the script, never as a part of it.
	exec.Command("osascript", "-e", "on run a", "-e", `display alert "AllDrop" message (item 1 of a)`, "-e", "end run", text).Run()
}

func openBrowser(link string) error {
	// Other users can see a command's arguments, but not its input.
	cmd := exec.Command("osascript")
	cmd.Stdin = strings.NewReader(`open location "` + link + `"`)
	return cmd.Run() // wait, because this program may be about to end
}
