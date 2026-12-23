package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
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
	c.token = string(b)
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
	s := httptest.NewServer(newHub("https://192.168.1.2:3737", "ABC234"))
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
	h := newHub("x", "ABC234")
	for _, c := range []struct {
		host, origin string
		code         int
	}{
		{"192.168.1.2:3737", "", 200}, {"localhost:3737", "http://localhost:3737", 200}, {"[::1]:3737", "", 200},
		{"evil.example:3737", "", 403}, {"192.168.1.2:3737", "http://evil.example", 403}, {"localhost:3737", "null", 403},
	} {
		r, w := httptest.NewRequest("GET", "/", nil), httptest.NewRecorder()
		r.Host = c.host
		if c.origin != "" {
			r.Header.Set("Origin", c.origin)
		}
		h.ServeHTTP(w, r)
		if w.Code != c.code {
			t.Errorf("host %q, origin %q: got %d, want %d", c.host, c.origin, w.Code, c.code)
		}
	}
}

func TestDiscovery(t *testing.T) {
	const port = 37370
	if a := findHost(port, 100*time.Millisecond); a != "" {
		t.Fatal("found a host before one started: ", a)
	}
	if err := answerSearches(port); err != nil {
		t.Skip(err)
	}
	if a := findHost(port, time.Second); !strings.HasSuffix(a, ":37370") {
		t.Fatalf("host not found: %q", a)
	}
}

func TestJoinCode(t *testing.T) {
	h := newHub("x", "ABC234")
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
	data, err := createCert()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(data, data)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go serve(ln, newHub("x", "ABC234"), &cert)
	trusted := x509.NewCertPool()
	trusted.AppendCertsFromPEM(data)
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: trusted, ServerName: "localhost"}}}
	for _, scheme := range []string{"https://", "http://"} { // both, on one port
		r, err := c.Get(scheme + ln.Addr().String())
		if err != nil || r.StatusCode != 200 {
			t.Fatal(scheme, r, err)
		}
	}
	r, w := httptest.NewRequest("GET", "http://192.168.1.2:3737/get/x/0", nil), httptest.NewRecorder()
	r.RemoteAddr = "192.168.1.9:5000"
	localOrRedirect(newHub("x", "ABC234")).ServeHTTP(w, r)
	if w.Code != 307 || w.Header().Get("Location") != "https://192.168.1.2:3737/" {
		t.Error("another device was served without encryption: ", w.Code)
	}
}
