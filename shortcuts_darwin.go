package main

import (
	_ "embed"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// The menu entry is a Quick Action, the kind that Automator makes.
//
//go:embed assets/quickaction.plist
var quickActionInfo string

//go:embed assets/quickaction.wflow
var quickAction string

// bundle returns the AllDrop.app that this program is in, or "".
func bundle() string {
	path, err := os.Executable()
	if err != nil {
		return ""
	}
	app, _, ok := strings.Cut(path, "/Contents/MacOS/")
	if !ok || !strings.HasSuffix(app, ".app") {
		return ""
	}
	return app
}

func installed() string {
	home, err := os.UserHomeDir()
	if err != nil || bundle() == "" {
		return ""
	}
	return filepath.Join(home, "Applications", "AllDrop.app")
}

func runsFrom(copy string) bool {
	// The same app may be in this folder already, but opened from elsewhere:
	// macOS can run a download from a hidden folder.
	return sameFile(bundle(), copy)
}

// copyProgram leaves out the mark of a download. The person has already told
// macOS to open this app, and would have to do that again for the copy.
func copyProgram(to string) error {
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		return err
	}
	fresh := to + ".new"
	os.RemoveAll(fresh)
	defer os.RemoveAll(fresh)
	if err := exec.Command("/usr/bin/ditto", "--noqtn", bundle(), fresh).Run(); err != nil {
		return err
	}
	// Not into the old folder: macOS stops programs whose file changes.
	if err := os.RemoveAll(to); err != nil {
		return err
	}
	return os.Rename(fresh, to)
}

func service(text string) string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Library", "Services", text+".workflow")
}

func hasShortcuts() bool {
	for _, text := range menuTexts {
		if exists(service(text)) {
			return true
		}
	}
	return false
}

func addShortcuts(text string) error {
	xml := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	// Through "open", so that macOS asks its questions in the name of AllDrop.
	run := "/usr/bin/open -n '" + strings.ReplaceAll(installed(), "'", `'\''`) + `' --args -- "$@"`
	dir := filepath.Join(service(text), "Contents")
	err := os.MkdirAll(dir, 0o755)
	if err == nil {
		err = errors.Join(
			os.WriteFile(filepath.Join(dir, "Info.plist"), []byte(strings.ReplaceAll(quickActionInfo, "TEXT", xml.Replace(text))), 0o644),
			os.WriteFile(filepath.Join(dir, "document.wflow"), []byte(strings.ReplaceAll(quickAction, "RUN_THIS", xml.Replace(run))), 0o644))
	}
	refreshServices()
	return err
}

func removeShortcuts() error {
	var errs []error
	for _, text := range menuTexts {
		errs = append(errs, os.RemoveAll(service(text)))
	}
	refreshServices()
	return errors.Join(errs...)
}

// refreshServices makes the Finder's menu change now, not at the next login.
func refreshServices() { exec.Command("/System/Library/CoreServices/pbs", "-update").Run() }
