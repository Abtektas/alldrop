//go:build !windows && !darwin

package main

import (
	"fmt"
	"os"
	"os/exec"
)

// prepare reports whether AllDrop runs without a terminal. Its shortcuts say so.
func prepare() (windowed bool) { return os.Getenv(inApp) != "" }

func notify(text string) { fmt.Fprintln(os.Stderr, text) }

func openBrowser(link string) error {
	cmd := exec.Command("xdg-open", link)
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}
