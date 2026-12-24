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
	script(`display alert "AllDrop" message ` + quoted(text)).Run()
}

// script takes its text as input, because other users can see a command's
// arguments, and the text may hold a link that lets its reader in.
func script(text string) *exec.Cmd {
	cmd := exec.Command("osascript")
	cmd.Stdin = strings.NewReader(text)
	return cmd
}

// quoted makes a text safe to put in a script.
func quoted(text string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(text) + `"`
}

func openBrowser(link string) error {
	return script("open location " + quoted(link)).Run() // wait, because this program may be about to end
}
