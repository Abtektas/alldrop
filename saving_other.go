//go:build !windows && !darwin

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// systemFolder reads the desktop's settings, because the folders' names depend
// on the person's language.
func systemFolder(place string) string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	key, path := "XDG_DOCUMENTS_DIR=", filepath.Join(home, "Documents")
	if place == "desktop" {
		key, path = "XDG_DESKTOP_DIR=", filepath.Join(home, "Desktop")
	}
	config, err := os.UserConfigDir()
	if err != nil {
		return path
	}
	data, _ := os.ReadFile(filepath.Join(config, "user-dirs.dirs"))
	for line := range strings.SplitSeq(string(data), "\n") {
		if value, ok := strings.CutPrefix(strings.TrimSpace(line), key); ok {
			value = strings.Trim(value, `"`)
			if rest, ok := strings.CutPrefix(value, "$HOME"); ok {
				value = home + rest
			}
			if filepath.IsAbs(value) {
				path = filepath.Clean(value)
			}
		}
	}
	return path
}

func chooseFolder(title, start string) (string, error) {
	cmd := exec.Command("zenity", "--file-selection", "--directory", "--title="+title, "--filename="+start+"/")
	if _, err := exec.LookPath("zenity"); err != nil {
		if _, err := exec.LookPath("kdialog"); err != nil {
			return "", errors.New("install zenity or kdialog to choose a folder")
		}
		if start == "" {
			start = "/"
		}
		cmd = exec.Command("kdialog", "--title", title, "--getexistingdirectory", start)
	}
	out, err := cmd.Output()
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 1 { // cancelled
		return "", nil
	}
	path := strings.TrimSuffix(string(out), "\n")
	if err == nil && !filepath.IsAbs(path) {
		err = errors.New("no folder")
	}
	return path, err
}

func openFolder(path string) error { return openBrowser(path) }

// Linux programs do not mark downloads; a new file cannot be run anyway.
func markDownloaded(string) {}

// showNote puts the text in the title, where it is never read as markup.
func showNote(text string) error {
	return exec.Command("notify-send", "--app-name=AllDrop", "--", text).Run()
}
