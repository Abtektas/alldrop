//go:build !windows && !darwin

package main

import (
	_ "embed"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

//go:embed assets/icon.svg
var iconSVG []byte

func dataPath(parts ...string) string {
	dir := os.Getenv("XDG_DATA_HOME")
	if !filepath.IsAbs(dir) {
		home, err := os.UserHomeDir()
		if err != nil {
			return ""
		}
		dir = filepath.Join(home, ".local", "share")
	}
	return filepath.Join(append([]string{dir}, parts...)...)
}

func installed() string            { return dataPath("alldrop", "alldrop") }
func copyProgram(to string) error  { return copyFile(to) }
func hasShortcuts() bool           { return exists(launcher()) }
func launcher() string             { return dataPath("applications", "alldrop.desktop") }
func kdeMenu() string              { return dataPath("kio", "servicemenus", "alldrop.desktop") }
func gnomeMenu(text string) string { return dataPath("nautilus", "scripts", text) }

func runsFrom(copy string) bool {
	path, err := os.Executable()
	return err == nil && sameFile(path, copy)
}

// launch returns the start of a command for a desktop file. Two rules apply, one
// after the other: for the argument in quotes, and for any text.
func launch(path string) string {
	arg := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "`", "\\`", "$", `\$`, "%", "%%").Replace(path)
	return "env " + inApp + `=1 "` + strings.ReplaceAll(arg, `\`, `\\`) + `"`
}

// addShortcuts writes an entry for the list of programs, and one each for the
// menus of the KDE and GNOME file managers.
func addShortcuts(text string) error {
	path := installed()
	run := launch(path) + " -- %F"
	write := func(to, content string) error {
		if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
			return err
		}
		return os.WriteFile(to, []byte(content), 0o755) // KDE and GNOME ignore menus that are not executable
	}
	icon := dataPath("alldrop", "icon.svg")
	return errors.Join(
		write(icon, string(iconSVG)),
		write(launcher(), "[Desktop Entry]\nType=Application\nName=AllDrop\nIcon="+icon+"\nCategories=Network;FileTransfer;\nExec="+run+"\n"),
		write(kdeMenu(), "[Desktop Entry]\nType=Service\nX-KDE-ServiceTypes=KonqPopupMenu/Plugin\nMimeType=application/octet-stream;\nActions=send;\nX-KDE-Priority=TopLevel\n\n"+
			"[Desktop Action send]\nName="+text+"\nIcon="+icon+"\nExec="+run+"\n"),
		write(gnomeMenu(text), "#!/bin/sh\n"+inApp+"=1 exec '"+strings.ReplaceAll(path, "'", `'\''`)+"' -- \"$@\"\n"),
	)
}

func removeShortcuts() error {
	paths := []string{launcher(), kdeMenu(), dataPath("alldrop", "icon.svg")}
	for _, text := range menuTexts {
		paths = append(paths, gnomeMenu(text))
	}
	var errs []error
	for _, p := range paths {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Only Windows gives a desktop icon the files that are dropped on it.
func personIconPath(string) string        { return "" }
func makePersonIcon(string, string) error { return errors.New("not possible on this system") }

func autostart() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "autostart", "alldrop.desktop")
}

func hasAutostart() bool { return exists(autostart()) }

func addAutostart() error {
	if err := os.MkdirAll(filepath.Dir(autostart()), 0o755); err != nil {
		return err
	}
	return os.WriteFile(autostart(), []byte("[Desktop Entry]\nType=Application\nName=AllDrop\nExec="+launch(installed())+" -background\n"), 0o644)
}

func removeAutostart() error {
	if err := os.Remove(autostart()); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
