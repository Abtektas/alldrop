package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSafeName(t *testing.T) {
	for _, c := range [][3]string{ // name, on Windows, elsewhere
		{"photo.jpg", "photo.jpg", "photo.jpg"},
		{"../../etc/passwd", "passwd", "passwd"},
		{`..\..\Startup\x.exe`, "x.exe", "x.exe"},
		{"..", "file", "file"},
		{".bashrc", "_bashrc", "_bashrc"},
		{"a.txt:stream", "a.txt_stream", "a.txt_stream"},
		{"x.exe. .", "x.exe", "x.exe. ."},
		{"con", "_con", "con"},
		{"Aux.txt", "_Aux.txt", "Aux.txt"},
		{"nul .txt", "_nul .txt", "nul .txt"},
		{"COM1.log", "_COM1.log", "COM1.log"},
		{"COM².log", "_COM².log", "COM².log"},
		{"com10.log", "com10.log", "com10.log"},
		{"1.log", "1.log", "1.log"},
		{"Desktop.ini", "Desktop.ini.download", "Desktop.ini"},
		{"x.LNK", "x.LNK.download", "x.LNK"},
		{"x.lnk.", "x.lnk.download", "x.lnk."},
	} {
		if got := safeName(c[0], "windows"); got != c[1] {
			t.Errorf("Windows: %q became %q", c[0], got)
		}
		if got := safeName(c[0], "linux"); got != c[2] {
			t.Errorf("%q became %q", c[0], got)
		}
	}
	long := safeName(strings.Repeat("文", 300)+".jpg", "linux")
	if len(long) > 240 || !strings.HasSuffix(long, "文.jpg") {
		t.Errorf("%d bytes: %q", len(long), long)
	}
}

func TestSystemFolders(t *testing.T) {
	for _, place := range []string{"documents", "desktop"} {
		path := systemFolder(place)
		t.Log(place, path)
		if !filepath.IsAbs(path) {
			t.Errorf("%s: %q", place, path)
		}
	}
	s := openStore(filepath.Join(t.TempDir(), "keys.json"))
	if place, path := s.saveFolder(); place != "documents" || path != filepath.Join(systemFolder("documents"), "AllDrop") {
		t.Error(place, path)
	}
	s.setFolder("desktop")
	if place, path := openStore(s.path).saveFolder(); place != "desktop" || path != filepath.Join(systemFolder("desktop"), "AllDrop") {
		t.Error(place, path)
	}
}

func TestSave(t *testing.T) {
	a, b := testNode(t, "A"), testNode(t, "B")
	addrA, _ := start(t, a)
	addrB, _ := start(t, b)
	if err := b.join(addrA, a.pairing.codes()[0]); err != nil {
		t.Fatal(err)
	}
	content := strings.Repeat("0123456789", 200000)
	for i, n := range []*node{a, b} { // the host, then a member
		addr := []string{addrA, addrB}[i]
		dir := t.TempDir()
		n.store.setFolder(dir)
		to, from := ownerPage(t, n, addr), ownerPage(t, a, addrA)
		for name, c := range map[string]*client{"to": to, "from": from} {
			r, err := http.Get(c.base + "/events?token=" + c.token + "&name=" + name + c.token[:4])
			if err != nil {
				t.Fatal(err)
			}
			defer r.Body.Close()
			c.events = bufio.NewScanner(r.Body)
		}
		var list []struct{ ID, Name string }
		target := ""
		for target == "" {
			from.wait("devices", &list)
			for _, d := range list {
				if d.Name == "to"+to.token[:4] {
					target = d.ID
				}
			}
		}
		// save runs one download; send is what the sender uploads, or "" to cut it.
		save := func(size int, send string) (int, string) {
			t.Helper()
			var o struct{ ID string }
			json.NewDecoder(from.post("/offer", strings.NewReader(fmt.Sprintf(`{"to":%q,"files":[{"name":"x.txt","size":%d}]}`, target, len(content)))).Body).Decode(&o)
			sent := make(chan bool)
			go func() {
				defer close(sent)
				var pull struct{ Pull string }
				from.wait("pull", &pull)
				body := strings.NewReader(send)
				r, _ := http.NewRequest("POST", from.base+"/put/"+pull.Pull, body)
				r.ContentLength = int64(len(content))
				r.Header.Set("X-Token", from.token)
				if res, err := http.DefaultClient.Do(r); err == nil {
					res.Body.Close()
				}
			}()
			c, answer := request(t, "POST", "http://"+addr+"/local/save", fmt.Sprintf(`{"id":%q,"file":0,"name":"../x.txt","size":%d}`, o.ID, size), "X-Key", n.ownerKey)
			<-sent
			return c, answer
		}
		files := func() (names []string) {
			entries, _ := os.ReadDir(dir)
			for _, e := range entries {
				names = append(names, e.Name())
			}
			return names
		}
		os.WriteFile(filepath.Join(dir, "x.txt"), []byte("mine"), 0o600)
		for _, want := range []string{"x (2).txt", "x (3).txt"} {
			if c, answer := save(len(content), content); c != 200 || !strings.HasSuffix(answer, "ok "+want+"\n") {
				t.Fatal(i, c, answer)
			}
			if got, _ := os.ReadFile(filepath.Join(dir, want)); string(got) != content {
				t.Error("wrong content: ", len(got))
			}
		}
		if old, _ := os.ReadFile(filepath.Join(dir, "x.txt")); string(old) != "mine" {
			t.Error("a file was replaced")
		}
		if runtime.GOOS == "windows" {
			if mark, _ := os.ReadFile(filepath.Join(dir, "x (2).txt:Zone.Identifier")); !strings.Contains(string(mark), "ZoneId=3") {
				t.Errorf("no mark of a download: %q", mark)
			}
		}
		// An interrupted file, and one with another size than the person saw
		for name, try := range map[string]func() (int, string){
			"cut":     func() (int, string) { return save(len(content), content[:len(content)/2]) },
			"larger":  func() (int, string) { return save(100, content) },
			"smaller": func() (int, string) { return save(len(content)+1, content) },
		} {
			if _, answer := try(); strings.Contains(answer, "ok") || len(files()) != 3 {
				t.Error(name, answer, files())
			}
		}
		if c, _ := request(t, "POST", "http://"+addr+"/local/save", `{"id":"`+newID()+`","file":0,"name":"x","size":1}`); c != 403 {
			t.Error("saved without the owner's key: ", c)
		}
		n.store.setFolder(filepath.Join(dir, "gone"))
		if c, _ := request(t, "POST", "http://"+addr+"/local/save", `{"id":"`+newID()+`","file":0,"name":"x","size":1}`, "X-Key", n.ownerKey); c != http.StatusInsufficientStorage {
			t.Error("a missing folder: ", c)
		}
		if exists(filepath.Join(dir, "gone")) {
			t.Error("a folder of the owner was made again")
		}
	}
}
