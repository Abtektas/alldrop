package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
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
//	hasAutostart, addAutostart, removeAutostart
//	personIconPath(label) string, makePersonIcon(path, to) error

var menuTexts = map[string]string{"en": "Send with AllDrop", "tr": "AllDrop ile gönder"}

func setShortcuts(how string, keys *store) error {
	to := installed()
	if to == "" {
		return errors.New("shortcuts are not possible here")
	}
	if how == "remove" {
		err := errors.Join(removeShortcuts(), removePersonIcons(keys))
		if !runsFrom(to) && !hasAutostart() { // Windows cannot delete a running program
			os.RemoveAll(to)
		}
		return err
	}
	text, ok := menuTexts[how]
	if !ok {
		return errors.New(`use "en", "tr" or "remove"`)
	}
	if err := install(); err != nil {
		return err
	}
	removeShortcuts() // perhaps in the other language
	return addShortcuts(text)
}

func install() error {
	to := installed()
	if to == "" {
		return errors.New("this is not possible here")
	}
	if runsFrom(to) || copyIsNewer() {
		return nil
	}
	return copyProgram(to)
}

func setAutostart(on bool) error {
	if !on {
		return removeAutostart()
	}
	if err := install(); err != nil {
		return err
	}
	return addAutostart()
}

// personIcon is an icon that sends the files dropped on it to one device.
type personIcon struct {
	To    string `json:"to"`    // the device's name
	Label string `json:"label"` // the icon's name, in the page's language
	Path  string `json:"path"`
}

func addPersonIcon(i personIcon, keys *store) error {
	if i.To == "" || i.To != shortName(i.To) || strings.HasPrefix(i.To, "-") {
		return errors.New("this name is not possible")
	}
	i.Path = personIconPath(cleanName(i.Label))
	if i.Path == "" {
		return errors.New("this is not possible here")
	}
	if exists(i.Path) {
		return errors.New("there is an icon with this name already")
	}
	if err := install(); err != nil {
		return err
	}
	if err := makePersonIcon(i.Path, i.To); err != nil {
		return err
	}
	keys.mu.Lock()
	defer keys.mu.Unlock()
	keys.Icons = append(slices.DeleteFunc(keys.Icons, func(o personIcon) bool { return o.To == i.To }), i)
	keys.save()
	return nil
}

func removePersonIcons(keys *store) error {
	keys.mu.Lock()
	defer keys.mu.Unlock()
	var errs []error
	for _, i := range keys.Icons {
		if err := os.Remove(i.Path); err != nil && !os.IsNotExist(err) {
			errs = append(errs, err)
		}
	}
	keys.Icons = nil
	keys.save()
	return errors.Join(errs...)
}

// updateCopy lets the shortcuts start this version, if they start an older one.
func updateCopy() {
	if to := installed(); to != "" && (hasShortcuts() || hasAutostart()) && !runsFrom(to) {
		for range 5 { // without the copy, the shortcuts still start the old version
			if install() == nil {
				return
			}
			time.Sleep(time.Second) // the old version may be about to end
		}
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
