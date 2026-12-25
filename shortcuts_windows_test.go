package main

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPersonIcon(t *testing.T) {
	path := filepath.Join(t.TempDir(), "Gönder - Anne.lnk")
	if err := makePersonIcon(path, `Anne "x" PC`); err != nil {
		t.Fatal(err)
	}
	read := `[Console]::OutputEncoding = [Text.Encoding]::UTF8; $l = (New-Object -ComObject Shell.Application).NameSpace('` + filepath.Dir(path) + `').Items().Item(0).GetLink; $l.Path; $l.Arguments`
	out, err := exec.Command("powershell", "-NoProfile", "-Command", read).CombinedOutput()
	got := strings.Split(strings.ReplaceAll(strings.TrimSpace(string(out)), "\r", ""), "\n")
	if err != nil || len(got) != 2 || !strings.EqualFold(got[0], installed()) || got[1] != `-to "Anne \"x\" PC" --` {
		t.Errorf("%q %v", got, err)
	}
}
