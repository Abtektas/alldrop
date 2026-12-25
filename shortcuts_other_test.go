//go:build !windows && !darwin

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestShortcuts(t *testing.T) {
	dir := filepath.Join(t.TempDir(), `a 'b' $c`)
	t.Setenv("XDG_DATA_HOME", dir)
	if hasShortcuts() || setShortcuts("xx") == nil {
		t.Fatal("unexpected shortcuts")
	}
	for _, how := range []string{"en", "tr"} {
		if err := setShortcuts(how); err != nil {
			t.Fatal(err)
		}
	}
	if !hasShortcuts() || !exists(installed()) || !exists(gnomeMenu(menuTexts["tr"])) || exists(gnomeMenu(menuTexts["en"])) {
		t.Error("the shortcuts are not complete")
	}
	// The menu must pass on names with spaces. A small script stands in for AllDrop.
	os.WriteFile(installed(), []byte("#!/bin/sh\nprintf '%s|' \"$ALLDROP_IN_APP\" \"$@\"\n"), 0o755)
	out, err := exec.Command(gnomeMenu(menuTexts["tr"]), "x y", "-z").Output()
	if err != nil || string(out) != "1|--|x y|-z|" {
		t.Errorf("%q %v", out, err)
	}
	if check, err := exec.LookPath("desktop-file-validate"); err == nil {
		if out, err := exec.Command(check, launcher()).CombinedOutput(); err != nil {
			t.Error(string(out))
		}
	}
	if err := setShortcuts("remove"); err != nil || hasShortcuts() || exists(installed()) {
		t.Error("the shortcuts were not removed: ", err)
	}
	filepath.Walk(dir, func(p string, i os.FileInfo, _ error) error {
		if !i.IsDir() && strings.Contains(p, "AllDrop") {
			t.Error("left behind: ", p)
		}
		return nil
	})
}
