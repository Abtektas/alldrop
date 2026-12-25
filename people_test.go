package main

import (
	"encoding/json"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// again is the same computer after AllDrop was closed and opened.
func again(n *node) *node {
	return newNode(n.name, n.port, false, n.cert, openStore(n.store.path))
}

func names(s *store) string {
	var list []string
	for _, p := range s.people() {
		list = append(list, p.Name)
	}
	return strings.Join(list, " ")
}

// Someone who was added once stays, whichever computer closes AllDrop first,
// and also where the search for other computers does not work.
func TestPeopleStay(t *testing.T) {
	a, b := testNode(t, "A"), testNode(t, "B")
	a.store.setName("Anna")
	addrA, stopA := start(t, a)
	if err := b.join(addrA, a.pairing.codes()[0]); err != nil {
		t.Fatal(err)
	}
	addrB, _ := start(t, b)
	page := ownerEvents(t, b, addrB, "Ben")
	page.wait("devices", new([]any))
	a.store.remember(a.hub.people())
	if names(a.store) != "Ben" || names(b.store) != "Anna" {
		t.Fatalf("not remembered: %q, %q", names(a.store), names(b.store))
	}

	// B restarts. It shows A at once and finds it without a search.
	b = again(b)
	addrB, _ = start(t, b)
	_, body := request(t, "GET", "http://"+addrB+"/local", "", "X-Key", b.ownerKey)
	var state struct{ People []person }
	if json.Unmarshal([]byte(body), &state); len(state.People) != 1 || state.People[0].Name != "Anna" {
		t.Error("the page does not show who is offline: ", body)
	}
	if !b.rejoin() {
		t.Fatal("B did not find A again")
	}

	// A restarts and joins B, which hosts now.
	stopA()
	b.leave()
	a = again(a)
	if names(a.store) != "Ben" {
		t.Error("A forgot B: ", names(a.store))
	}
	if err := a.join(addrB, ""); err != nil {
		t.Fatal("A needed a code again: ", err)
	}
	if len(a.store.people()) != 1 || a.store.people()[0].Addr != addrB {
		t.Error("A is not remembered once with its address: ", a.store.people())
	}
}

// The owner can take a computer off the list. It needs no code to come back.
func TestForgetPerson(t *testing.T) {
	a, b := testNode(t, "A"), testNode(t, "B")
	addrA, _ := start(t, a)
	addrB, stopB := start(t, b)
	if err := b.join(addrA, a.pairing.codes()[0]); err != nil {
		t.Fatal(err)
	}
	if c, _ := request(t, "POST", "http://"+addrB+"/local/forget", a.store.computer()); c != 403 || names(b.store) != "A" {
		t.Error("removed without the owner's key: ", c)
	}
	if c, _ := request(t, "POST", "http://"+addrB+"/local/forget", a.store.computer(), "X-Key", b.ownerKey); c != 204 || names(b.store) != "" {
		t.Error("not removed: ", c, names(b.store))
	}
	stopB()
	if b = again(b); names(b.store) != "" {
		t.Error("back after a restart: ", names(b.store))
	}
	if err := b.join(addrA, ""); err != nil || names(b.store) != "A" {
		t.Error("not back after connecting: ", err, names(b.store))
	}
}

// A host that restarts quickly answers like before, with the same certificate.
// Its members must notice that it has forgotten them, and join again.
func TestHostRestartsQuickly(t *testing.T) {
	a, b := testNode(t, "A"), testNode(t, "B")
	addr, stop := start(t, a)
	if err := b.join(addr, a.pairing.codes()[0]); err != nil {
		t.Fatal(err)
	}
	b.step()
	old := b.member
	stop()
	old.client.CloseIdleConnections()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	a = again(a)
	go serve(ln, a, a.cert)
	b.step()
	if b.member == nil || b.member == old || b.member.code != a.hub.memberKey {
		t.Error("B did not join A again")
	}
}

// B knows A. When C is added to B, A and C must know each other too, also if C
// is the one that hosts. Otherwise B can be with only one of them at a time.
func TestKeysGoBothWays(t *testing.T) {
	a, b, c := testNode(t, "A"), testNode(t, "B"), testNode(t, "C")
	addrA, _ := start(t, a)
	addrC, _ := start(t, c)
	if err := b.join(addrA, a.pairing.codes()[0]); err != nil {
		t.Fatal(err)
	}
	b.leave()
	if err := b.join(addrC, c.pairing.codes()[0]); err != nil {
		t.Fatal(err)
	}
	a.pledge = time.Time{}
	if err := a.join(addrC, ""); err != nil {
		t.Error("C does not know A: ", err)
	}
	for _, code := range []string{"", c.hub.code, c.pairing.codes()[0]} {
		body, _ := json.Marshal(together{Code: code, Keys: []string{newID()}})
		if s, _ := request(t, "POST", "http://"+addrC+"/together", string(body)); s != 403 {
			t.Error("a stranger got the keys: ", s)
		}
		m := newMembership(addrC, c.pairing.print)
		r, err := m.client.Post("https://"+addrC+"/together", "", strings.NewReader(string(body)))
		if err != nil || r.StatusCode != 403 {
			t.Error("a stranger got the keys: ", r, err)
		}
	}
	if len(c.store.keys()) != 3 {
		t.Error("C has the wrong keys: ", len(c.store.keys()))
	}
}

func TestStoreIsNotReplaced(t *testing.T) {
	path := t.TempDir() + "/keys.json"
	os.WriteFile(path, []byte(`{"trus`), 0o600)
	openStore(path)
	if old, _ := os.ReadFile(path + ".damaged"); string(old) != `{"trus` {
		t.Error("a damaged file was not kept")
	}
	path = t.TempDir() // a folder cannot be read as a file
	if s := openStore(path); s.path != "" || len(s.keys()) != 1 {
		t.Error("a file that could not be read may be replaced")
	}
}
