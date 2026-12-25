package main

import (
	"bufio"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// ownerPage opens an owner's page on a running node.
func ownerPage(t *testing.T, n *node, addr string) *client {
	c := &client{t: t, base: "http://" + addr}
	_, body := request(t, "POST", c.base+"/join", "", "X-Key", n.ownerKey)
	var joined struct{ Token string }
	json.Unmarshal([]byte(body), &joined)
	c.token = joined.Token
	return c
}

func TestPickedFiles(t *testing.T) {
	a, b := testNode(t, "A"), testNode(t, "B")
	addrA, _ := start(t, a)
	addrB, _ := start(t, b)
	if err := b.join(addrA, a.pairing.codes()[0]); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "secret folder") // a name that no random ID contains
	os.Mkdir(dir, 0o700)
	want := make([]byte, 3<<20)
	rand.Read(want)
	path := filepath.Join(dir, "ç photo.jpg")
	os.WriteFile(path, want, 0o600)
	empty := filepath.Join(dir, "empty")
	os.WriteFile(empty, nil, 0o600)

	for name, n := range map[string]*node{"host": a, "member": b} {
		addr := map[*node]string{a: addrA, b: addrB}[n]
		_, p, _ := net.SplitHostPort(addr)
		port, _ := strconv.Atoi(p)
		for i, paths := range [][]string{{path}, {empty, dir}} {
			fresh, err := handOver(port, n.store, n.id, paths, "")
			if err != nil || fresh != (i == 0) {
				t.Fatal(name, i, fresh, err)
			}
		}
		if _, err := handOver(port, testNode(t, "C").store, n.id, []string{path}, ""); err == nil {
			t.Error("another user chose files")
		}
		if _, err := handOver(port, n.store, "other run", []string{path}, ""); err == nil {
			t.Error("a proof for another run was accepted")
		}
		_, body := request(t, "GET", "http://"+addr+"/local", "", "X-Key", n.ownerKey)
		var state struct {
			Files   []pickedFile
			Skipped bool
		}
		json.Unmarshal([]byte(body), &state)
		if len(state.Files) != 2 || state.Files[0].Name != "ç photo.jpg" || !state.Skipped || strings.Contains(body, filepath.Base(dir)) {
			t.Fatal(name, body)
		}

		// Send both to a page on the other computer.
		from, to := ownerPage(t, n, addr), ownerPage(t, a, addrA)
		for _, c := range []*client{to, from} {
			r, err := http.Get(c.base + "/events?token=" + c.token + "&name=" + name + c.token[:4])
			if err != nil {
				t.Fatal(err)
			}
			defer r.Body.Close()
			c.events = bufio.NewScanner(r.Body)
		}
		var list []struct{ ID, Name string }
		from.wait("devices", &list)
		target := ""
		for _, d := range list {
			if d.Name == name+to.token[:4] {
				target = d.ID
			}
		}
		offer := fmt.Sprintf(`{"to":%q,"files":[{"name":"a","size":%d},{"name":"b","size":0}]}`, target, len(want))
		var o struct{ ID string }
		json.NewDecoder(from.post("/offer", strings.NewReader(offer)).Body).Decode(&o)
		for i, f := range state.Files {
			got := make(chan []byte)
			go func() {
				r, err := http.Get(to.base + "/get/" + o.ID + "/" + strconv.Itoa(i))
				if err != nil {
					got <- nil
					return
				}
				defer r.Body.Close()
				b, _ := io.ReadAll(r.Body)
				got <- b
			}()
			var pull struct{ Pull string }
			from.wait("pull", &pull)
			put := "http://" + addr + "/local/put?pull=" + pull.Pull + "&file="
			if c, _ := request(t, "POST", put+f.ID, "", "X-Token", from.token); c != 403 {
				t.Error("a file was read without the owner's key: ", c)
			}
			if c, _ := request(t, "POST", put+newID(), "", "X-Token", from.token, "X-Key", n.ownerKey); c != 404 {
				t.Error("an unknown file: ", c)
			}
			if c, answer := request(t, "POST", put+f.ID, "", "X-Token", from.token, "X-Key", n.ownerKey); c != 200 || !strings.HasSuffix(answer, "ok\n") {
				t.Error(name, c, answer)
			}
			if b := <-got; len(b) != int(f.Size) || i == 0 && string(b) != string(want) {
				t.Error(name, "wrong content: ", len(b))
			}
		}

		if c, _ := request(t, "POST", "http://"+addr+"/local/taken", "", "X-Key", n.ownerKey); c != 204 || len(n.waiting) != 0 {
			t.Error("the files are still waiting: ", c)
		}
	}
}

func TestLaterFilesReplaceWaitingOnes(t *testing.T) {
	n := testNode(t, "A")
	path := filepath.Join(t.TempDir(), "x")
	os.WriteFile(path, nil, 0o600)
	n.pick([]string{path}, "")
	n.pick([]string{path}, "")
	if len(n.waiting) != 2 {
		t.Error("files chosen together were separated: ", len(n.waiting))
	}
	n.pickedAt = time.Now().Add(-time.Minute)
	if !n.pick([]string{path}, "") || len(n.waiting) != 1 {
		t.Error("old files are still waiting: ", len(n.waiting))
	}
}

func TestReopenedPageKeepsItsName(t *testing.T) {
	h := newHub(testLink, "ABC234")
	a := &device{id: "a", name: "PC", addr: "x"}
	h.devices["a"] = a
	b := &device{id: "b", addr: "x"}
	if got := h.nameFor(b, "PC"); got != "PC" {
		t.Error("a closed page kept its name: ", got)
	}
	a.events = make(chan []byte)
	if got := h.nameFor(b, "PC"); got != "PC (2)" {
		t.Error("two open pages have the same name: ", got)
	}
}
