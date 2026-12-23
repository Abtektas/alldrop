package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testLink() string { return "https://192.168.1.2:3737" }

func testNode(t *testing.T, name string) *node {
	data, err := createCert()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(data, data)
	if err != nil {
		t.Fatal(err)
	}
	return newNode(name, 37370, false, cert, openStore(t.TempDir()+"/keys.json"))
}

// start serves a node on its own local port and returns its address.
func start(t *testing.T, n *node) (addr string, stop func()) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go serve(ln, n, n.cert)
	return ln.Addr().String(), func() { ln.Close() }
}

type client struct {
	t      *testing.T
	base   string
	token  string
	events *bufio.Scanner
}

func join(t *testing.T, base, name string) *client {
	c := &client{t: t, base: base}
	j := c.post("/join", strings.NewReader("abc234")) // case does not matter
	b, _ := io.ReadAll(j.Body)
	if j.StatusCode != 200 {
		t.Fatal("join: ", j.Status)
	}
	var joined struct{ Token string }
	json.Unmarshal(b, &joined)
	c.token = joined.Token
	r, err := http.Get(base + "/events?token=" + c.token + "&name=" + name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Body.Close() })
	c.events = bufio.NewScanner(r.Body)
	return c
}

func (c *client) wait(event string, into any) {
	c.t.Helper()
	for c.events.Scan() {
		if c.events.Text() == "event: "+event {
			c.events.Scan()
			json.Unmarshal([]byte(strings.TrimPrefix(c.events.Text(), "data: ")), into)
			return
		}
	}
	c.t.Fatal("no event: " + event)
}

func (c *client) post(path string, body io.Reader) *http.Response {
	req, _ := http.NewRequest("POST", c.base+path, body)
	req.Header.Set("X-Token", c.token)
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	return r
}

func setup(t *testing.T, size int) (from, to *client, id string) {
	s := httptest.NewServer(newHub(testLink, "ABC234"))
	t.Cleanup(s.CloseClientConnections)
	from = join(t, s.URL, "A")
	from.wait("hello", new(any))
	to = join(t, s.URL, "B")
	var list []struct{ ID, Name string }
	for len(list) == 0 {
		from.wait("devices", &list)
	}
	r := from.post("/offer", strings.NewReader(fmt.Sprintf(`{"to":%q,"files":[{"name":"../ç \"x\".txt","size":%d}]}`, list[0].ID, size)))
	var o struct{ ID string }
	json.NewDecoder(r.Body).Decode(&o)
	if o.ID == "" {
		t.Fatal("offer failed: ", r.Status)
	}
	to.wait("offer", new(any))
	return from, to, o.ID
}

func TestTransfer(t *testing.T) {
	want := bytes.Repeat([]byte("alldrop!"), 1<<18)
	from, to, id := setup(t, len(want))
	go func() {
		var p struct{ Pull string }
		from.wait("pull", &p)
		if r := to.post("/put/"+p.Pull, bytes.NewReader(want)); r.StatusCode != 404 {
			t.Error("another device could upload in the sender's place")
		}
		if r := from.post("/put/"+p.Pull, bytes.NewReader(want)); r.StatusCode != 204 {
			t.Error("upload: ", r.Status)
		}
	}()
	r, err := http.Get(to.base + "/get/" + id + "/0")
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r.Body)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("content differs", err)
	}
	if d := r.Header.Get("Content-Disposition"); !strings.Contains(d, "%C3%A7%20_x_.txt") || strings.Contains(d, "..") {
		t.Error("bad file name: ", d)
	}
}

// A sender that dies midway must produce a failed download, not a short file.
func TestInterrupted(t *testing.T) {
	from, to, id := setup(t, 1<<20)
	go func() {
		var p struct{ Pull string }
		from.wait("pull", &p)
		body, w := io.Pipe()
		go func() { w.Write(make([]byte, 1<<19)); w.CloseWithError(io.ErrClosedPipe) }()
		req, _ := http.NewRequest("POST", from.base+"/put/"+p.Pull, body)
		req.ContentLength = 1 << 20
		req.Header.Set("X-Token", from.token)
		http.DefaultClient.Do(req)
	}()
	r, err := http.Get(to.base + "/get/" + id + "/0")
	if err == nil {
		_, err = io.ReadAll(r.Body)
	}
	if err == nil {
		t.Fatal("short download looked complete")
	}
}

func TestDecline(t *testing.T) {
	from, to, id := setup(t, 1)
	to.post("/decline?id="+id, nil)
	var gone string
	from.wait("gone", &gone)
	if r, _ := http.Get(to.base + "/get/" + id + "/0"); gone != id || r.StatusCode != 204 {
		t.Error("declined file is still offered")
	}
}

func TestForeignSitesAreRefused(t *testing.T) {
	h := testNode(t, "x")
	for _, c := range []struct {
		host, origin string
		code         int
	}{
		{"192.168.1.2:3737", "", 200}, {"localhost:3737", "http://localhost:3737", 200}, {"[::1]:3737", "", 200},
		{"evil.example:3737", "", 403}, {"192.168.1.2:3737", "http://evil.example", 403}, {"localhost:3737", "null", 403},
	} {
		r, w := httptest.NewRequest("GET", "/", nil), httptest.NewRecorder()
		r.Host = c.host
		r.RemoteAddr = "127.0.0.1:5000"
		if c.origin != "" {
			r.Header.Set("Origin", c.origin)
		}
		h.ServeHTTP(w, r)
		if w.Code != c.code {
			t.Errorf("host %q, origin %q: got %d, want %d", c.host, c.origin, w.Code, c.code)
		}
	}
}

func TestJoinCode(t *testing.T) {
	h := newHub(testLink, "ABC234")
	try := func(code, ip string) int {
		r, w := httptest.NewRequest("POST", "http://127.0.0.1/join", strings.NewReader(code)), httptest.NewRecorder()
		r.RemoteAddr = ip + ":5000"
		h.ServeHTTP(w, r)
		return w.Code
	}
	for i := 0; i < wrongPerMin; i++ {
		if c := try("WRONG2", "10.0.0.9"); c != 401 {
			t.Fatal("wrong code: ", c)
		}
	}
	if c := try("ABC234", "10.0.0.9"); c != 429 {
		t.Error("guessing is not limited: ", c)
	}
	if c := try("ABC234", "10.0.0.8"); c != 200 {
		t.Error("a guesser locked out another device: ", c)
	}
	for _, req := range []*http.Request{
		httptest.NewRequest("GET", "http://127.0.0.1/events?token="+newID(), nil),
		httptest.NewRequest("GET", "http://127.0.0.1/events", nil),
		httptest.NewRequest("POST", "http://127.0.0.1/offer", strings.NewReader(`{"to":"x","files":[{"name":"a","size":1}]}`)),
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != 403 {
			t.Errorf("%s without joining: %d", req.URL.Path, w.Code)
		}
	}
}

func TestNames(t *testing.T) {
	for in, want := range map[string]string{
		"photo_\u202egpj.exe": "photo_gpj.exe", `C:\a\b.txt`: "b.txt", "../../etc/passwd": "passwd",
		"a\r\nb": "ab", "..": "file", "": "file", "naïve 日本.txt": "naïve 日本.txt",
	} {
		if got := cleanName(in); got != want {
			t.Errorf("cleanName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestEncryption(t *testing.T) {
	n := testNode(t, "x")
	addr, _ := start(t, n)
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	for _, scheme := range []string{"https://", "http://"} { // both, on one port
		r, err := c.Get(scheme + addr)
		if err != nil || r.StatusCode != 200 {
			t.Fatal(scheme, r, err)
		}
	}
	r, w := httptest.NewRequest("GET", "http://192.168.1.2:3737/get/x/0", nil), httptest.NewRecorder()
	r.RemoteAddr = "192.168.1.9:5000"
	n.ServeHTTP(w, r)
	if w.Code != 307 || w.Header().Get("Location") != "https://192.168.1.2:3737/" {
		t.Error("another device was served without encryption: ", w.Code)
	}
}

func TestComputers(t *testing.T) {
	a, b := testNode(t, "A"), testNode(t, "B")
	addr, _ := start(t, a)
	if err := b.join(addr, ""); err != errRefused {
		t.Fatal("strangers connected without a code: ", err)
	}
	if err := b.join(addr, "WRONG2"); err != errRefused {
		t.Fatal("a wrong code was accepted: ", err)
	}
	if err := b.join(addr, strings.ToLower(a.hub.guard.code)); err != nil {
		t.Fatal(err)
	}
	if b.hub != nil || b.member.name != "A" || !b.member.alive() {
		t.Fatal("B is not a member")
	}
	if err := a.join(addr, ""); err != errBusy {
		t.Error("A gave up hosting right after B joined: ", err)
	}

	// The owner's page on B joins A's hub without a code; nobody else's does.
	page := func(key string) (int, string) {
		r, w := httptest.NewRequest("POST", "http://localhost:3737/join", nil), httptest.NewRecorder()
		r.RemoteAddr = "127.0.0.1:5000"
		r.Header.Set("X-Key", key)
		b.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	if c, body := page(b.store.Local); c != 200 || !strings.Contains(body, a.hub.guard.code) {
		t.Error("the owner's page could not join: ", c, body)
	}
	if c, _ := page("x"); c != 401 {
		t.Error("a page without the owner's key joined: ", c)
	}

	// From now on they know each other, whichever of them hosts.
	b.leave()
	addrB, _ := start(t, b)
	a.pledge = time.Time{}
	if err := a.join(addrB, ""); err != nil {
		t.Fatal("the computers forgot each other: ", err)
	}
	// Also after a restart.
	if keys := openStore(b.store.path).keys(); len(keys) != 2 {
		t.Error("B did not save its keys: ", len(keys))
	}
}

// Someone who relays messages between two computers has another certificate.
func TestManInTheMiddle(t *testing.T) {
	a, b, evil := testNode(t, "A"), testNode(t, "B"), testNode(t, "E")
	b.store.trust(a.store.keys())
	addr, _ := start(t, a)
	relay := newMembership(addr, sha256.Sum256(a.cert.Certificate[0]))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go serve(ln, relay.proxy, evil.cert)
	for _, code := range []string{"", a.hub.guard.code} {
		if err := b.join(ln.Addr().String(), code); err != errRefused {
			t.Errorf("code %q went through a relay: %v", code, err)
		}
	}
	if err := b.join(addr, ""); err != nil {
		t.Error("the direct way fails: ", err)
	}
}
