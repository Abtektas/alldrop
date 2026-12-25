package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
)

// Shortcuts let people send files without opening AllDrop first: an entry in the
// menu of a right click, and an icon. They are made only when the owner asks.
//
// They start a copy of the program in a folder of its own, because a download is
// easily moved or deleted. Each system's file has these functions:
//
//	installed() string         where the copy goes, or "" if that is impossible
//	hasShortcuts() bool
//	addShortcuts(string) error with the text for the menu
//	removeShortcuts() error
//	copyProgram(string) error  makes the copy

var menuTexts = map[string]string{"en": "Send with AllDrop", "tr": "AllDrop ile gönder"}

func setShortcuts(how string) error {
	to := installed()
	if to == "" {
		return errors.New("shortcuts are not possible here")
	}
	if how == "remove" {
		err := removeShortcuts()
		if !runsFrom(to) { // Windows cannot delete a running program
			os.RemoveAll(to)
		}
		return err
	}
	text, ok := menuTexts[how]
	if !ok {
		return errors.New(`use "en", "tr" or "remove"`)
	}
	if !runsFrom(to) {
		if err := copyProgram(to); err != nil {
			return err
		}
	}
	removeShortcuts() // perhaps in the other language
	return addShortcuts(text)
}

// updateCopy lets the shortcuts start this version, if they start another one.
func updateCopy() {
	if to := installed(); to != "" && hasShortcuts() && !runsFrom(to) {
		copyProgram(to) // without it, the shortcuts still start the old version
	}
}

func sameFile(a, b string) bool {
	x, errX := os.Stat(a)
	y, errY := os.Stat(b)
	return errX == nil && errY == nil && os.SameFile(x, y)
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// copyFile copies this program in one step, so that no half copy remains.
func copyFile(to string) error {
	path, err := os.Executable()
	if err != nil {
		return err
	}
	from, err := os.Open(path)
	if err != nil {
		return err
	}
	defer from.Close()
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		return err
	}
	out, err := os.OpenFile(to+".new", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, from)
	if err = errors.Join(err, out.Close()); err == nil {
		err = os.Rename(to+".new", to)
	}
	if err != nil {
		os.Remove(to + ".new")
	}
	return err
}
