package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestMarkDownloaded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ç x.txt")
	os.WriteFile(path, nil, 0o600)
	markDownloaded(path)
	out, err := exec.Command("/usr/bin/xattr", "-p", "com.apple.quarantine", path).CombinedOutput()
	if err != nil || !strings.HasPrefix(string(out), "0081;") {
		t.Errorf("%s %v", out, err)
	}
}

func TestShowNote(t *testing.T) {
	if err := showNote(`"Ayşe" \ size 2 dosya göndermek istiyor`); err != nil {
		t.Error(err)
	}
}
