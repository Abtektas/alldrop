package main

import (
	"bufio"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// A computer without a page can be offered a file. Its page then gets the offer.
func TestStandby(t *testing.T) {
	a, b := testNode(t, "A"), testNode(t, "B")
	addrA, _ := start(t, a)
	addrB, _ := start(t, b)
	if err := b.join(addrA, a.pairing.codes()[0]); err != nil {
		t.Fatal(err)
	}
	for name, n := range map[string]*node{"host": a, "member": b} {
		addr := map[*node]string{a: addrA, b: addrB}[n]
		n.stay.Store(true)
		n.store.setName("Mum " + name)
		opened, ended := make(chan bool, 9), make(chan bool)
		go func() {
			n.standOnce("http://"+addr, func() { opened <- true })
			close(ended)
		}()
		sender := ownerEvents(t, a, addrA, "sender "+name)
		var list []struct{ ID, Name string }
		target := ""
		for target == "" {
			sender.wait("devices", &list)
			for _, d := range list {
				if d.Name == "Mum "+name {
					target = d.ID
				}
			}
		}
		if n == b && n.pages != 0 { // the sender's page is on A
			t.Error("the stand-in counts as a page: ", n.pages)
		}
		for range 2 {
			if r := sender.post("/offer", strings.NewReader(fmt.Sprintf(`{"to":%q,"files":[{"name":"x","size":1}]}`, target))); r.StatusCode != 200 {
				t.Fatal(r.Status)
			}
		}
		select {
		case <-opened:
		case <-time.After(5 * time.Second):
			t.Fatal("the page did not open")
		}
		page := ownerEvents(t, n, addr, "Mum "+name)
		var offer struct{ From string }
		page.wait("offer", &offer)
		if offer.From != "sender "+name {
			t.Error("wrong offer: ", offer)
		}
		select {
		case <-ended:
		case <-time.After(5 * time.Second):
			t.Error("the stand-in stayed beside the page")
		}
		if len(opened) != 0 {
			t.Error("every offer opened a page")
		}
	}
}

// ownerEvents opens an owner's page with its events.
func ownerEvents(t *testing.T, n *node, addr, name string) *client {
	c := ownerPage(t, n, addr)
	r, err := http.Get(c.base + "/events?token=" + c.token + "&name=" + strings.ReplaceAll(name, " ", "+"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Body.Close() })
	c.events = bufio.NewScanner(r.Body)
	return c
}

// Who types the address gets the page from the program, never the key.
func TestOpenPage(t *testing.T) {
	n := testNode(t, "A")
	addr, _ := start(t, n)
	ask := func(headers ...string) (int, string) { return request(t, "POST", "http://"+addr+"/local/page", "", headers...) }
	if c, _ := ask(); c != 403 {
		t.Error("opened a page although AllDrop must not: ", c)
	}
	opened := make(chan bool, 9)
	n.openPage = func() { opened <- true }
	if c, _ := ask("Origin", "http://example.com"); c != 403 {
		t.Error("another website opened a page: ", c)
	}
	for range 3 {
		if c, body := ask(); c != 204 || body != "" {
			t.Error("wrong answer: ", c, body)
		}
	}
	<-opened
	time.Sleep(50 * time.Millisecond)
	if len(opened) != 0 {
		t.Error("a double click opened more than one page")
	}
}
