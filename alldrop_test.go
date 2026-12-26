package main

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
	c.listen(name)
	return c
}

// listen opens the page's events, under this name, until the test ends.
func (c *client) listen(name string) {
	c.t.Helper()
	r, err := http.Get(c.base + "/events?token=" + c.token + "&name=" + url.QueryEscape(name))
	if err != nil {
		c.t.Fatal(err)
	}
	c.t.Cleanup(func() { r.Body.Close() })
	c.events = bufio.NewScanner(r.Body)
}

// request sends one request with pairs of header names and values.
func request(t *testing.T, method, url, body string, headers ...string) (int, string) {
	t.Helper()
	r, _ := http.NewRequest(method, url, strings.NewReader(body))
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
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
	var ended struct{ ID, Why string }
	from.wait("ended", &ended)
	if ended.ID != id || ended.Why != "declined" {
		t.Error("the sender does not learn that the receiver declined: ", ended)
	}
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
	try := func(code, from string) int {
		r, w := httptest.NewRequest("POST", "http://127.0.0.1/join", strings.NewReader(code)), httptest.NewRecorder()
		r.RemoteAddr = from
		h.ServeHTTP(w, r)
		return w.Code
	}
	// All at once: a slow check must not let extra guesses through.
	var wg sync.WaitGroup
	var checked atomic.Int32
	for range 100 {
		wg.Go(func() {
			if try("WRONG2", "10.0.0.9:5000") == 401 {
				checked.Add(1)
			}
		})
	}
	wg.Wait()
	if n := checked.Load(); n != wrongPerMin {
		t.Error("guesses checked: ", n)
	}
	if c := try("ABC234", "10.0.0.9:5000"); c != 429 {
		t.Error("guessing is not limited: ", c)
	}
	for range 50 {
		if c := try("ABC234", "10.0.0.8:5000"); c != 200 {
			t.Fatal("a guesser locked out another device, or right codes are counted: ", c)
		}
	}
	// One device can have any number of IPv6 addresses in its network.
	for i := range wrongPerMin {
		try("WRONG2", fmt.Sprintf("[2001:db8::%x]:5000", i+1))
	}
	if c := try("WRONG2", "[2001:db8::ffff]:5000"); c != 429 {
		t.Error("changing the IPv6 address allows more guesses: ", c)
	}
	for i := range wrongTotal {
		try("WRONG2", fmt.Sprintf("10.1.%d.%d:5000", i/250, i%250))
	}
	if c := try("WRONG2", "10.2.0.1:5000"); c != 429 {
		t.Error("many addresses together are not limited: ", c)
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
		strings.Repeat("x", 500) + ".jpeg": strings.Repeat("x", 80) + "_" + strings.Repeat("x", 14) + ".jpeg",
		"a\r\nb":                           "ab", "..": "file", "": "file", "naïve 日本.txt": "naïve 日本.txt",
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
	if err := b.join(addr, a.hub.code); err != errRefused {
		t.Fatal("the guest code gave lasting trust: ", err)
	}
	code := a.pairing.codes()[0]
	if err := b.join(addr, " "+strings.ToLower(code)); err != nil {
		t.Fatal(err)
	}
	if err := testNode(t, "C").join(addr, code); err != errRefused {
		t.Fatal("a code worked twice: ", err)
	}
	if b.hub != nil || b.member.name != "A" || !b.member.alive() {
		t.Fatal("B is not a member")
	}
	if err := a.join(addr, ""); err != errBusy {
		t.Error("A gave up hosting right after B joined: ", err)
	}

	// The owner's page on B joins A's hub without a code; nobody else's does.
	addrB, _ := start(t, b)
	page := func(key string) (int, string) {
		return request(t, "POST", "http://"+addrB+"/join", "", "X-Key", key)
	}
	c, body := page(b.ownerKey)
	if c != 200 || !strings.Contains(body, a.hub.code) || strings.Contains(body, a.hub.memberKey) {
		t.Error("the owner's page could not join: ", c, body)
	}
	for _, d := range a.hub.devices {
		if d.guest {
			t.Error("the owner of a member computer is taken for a guest")
		}
	}
	if c, _ := page("x"); c != 401 {
		t.Error("a page without the owner's key joined: ", c)
	}

	// From now on they know each other, whichever of them hosts.
	b.leave()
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
	for _, code := range []string{"", a.pairing.codes()[0]} {
		if err := b.join(ln.Addr().String(), code); err != errRefused {
			t.Errorf("code %q went through a relay: %v", code, err)
		}
	}
	if err := b.join(addr, ""); err != nil {
		t.Error("the direct way fails: ", err)
	}
}

// A fake host that has the code's key ready for its own certificate must not
// get further than its guesses.
func TestFakeHost(t *testing.T) {
	a, b, evil := testNode(t, "A"), testNode(t, "B"), testNode(t, "E")
	code := a.pairing.codes()[0]
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var seen []pairRequest
	go serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var q pairRequest
		json.Unmarshal(body, &q)
		seen = append(seen, q)
		r.Body = io.NopCloser(bytes.NewReader(body))
		evil.servePair(w, r) // with its own codes, which are wrong
	}), evil.cert)
	if err := b.join(ln.Addr().String(), code); err != errRefused {
		t.Fatal("the fake host was believed: ", err)
	}
	if len(seen) != 1 || len(seen[0].Proofs) != 0 {
		t.Error("a computer proved something to a host that does not know the code: ", seen)
	}
	for _, bad := range []string{strings.Repeat("A", 500), "ABC"} {
		if err := b.join(ln.Addr().String(), bad); err != errRefused || b.switching {
			t.Error("a code of the wrong length: ", err)
		}
	}
}

func TestPairingExchange(t *testing.T) {
	p := &pairing{}
	code, nonce := p.codes()[0], newID()
	side, _ := newCPace(code, pairContext(p.print), []byte(nonce))
	offer := func() string {
		o, err := p.offer(nonce, side.share)
		if err != nil {
			t.Fatal(err)
		}
		k, err := side.pairKey(o[0].Share, nonce, side.share, o[0].Share)
		if err != nil || o[0].Proof != prove(k, "host", p.print, nonce) {
			t.Fatal("the two sides disagree: ", err)
		}
		return prove(k, "member", p.print, nonce)
	}
	proof := offer()
	if _, err := p.offer(nonce, side.share); err == nil {
		t.Error("an exchange was replaced")
	}
	if p.finish(nonce, "wrong") != "" || p.finish(nonce, proof) != "" {
		t.Error("an exchange allowed a second proof")
	}
	proof = offer()
	if p.finish(nonce, proof) != code {
		t.Error("the right proof was refused")
	}
	proof = offer()
	e := p.open[nonce]
	e.born = e.born.Add(-exchangeTime - time.Second)
	p.open[nonce] = e
	if p.finish(nonce, proof) != "" {
		t.Error("an old exchange still works")
	}
	if _, err := p.offer(newID(), make([]byte, 32)); err == nil {
		t.Error("a share that gives a known key was accepted")
	}
}

// The numbers are from the appendix of draft-irtf-cfrg-cpace.
func TestCPace(t *testing.T) {
	h := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	context, session := h("0b415f696e69746961746f720b425f726573706f6e646572"), h("7e4b4791d6a8ef019b936c79fb7f2c57")
	if g := cpaceGenerator([]byte("Password"), context, session); !bytes.Equal(g, h("d04bf6d41f6a289632a2e929fa29bebd51092512a7829fdde7d314b62f05a73f")) {
		t.Fatalf("generator %x", g)
	}
	side := func(secret, share string) *cpaceSide {
		k, err := ecdh.X25519().NewPrivateKey(h(secret))
		if err != nil {
			t.Fatal(err)
		}
		s, err := cpaceWith(k, []byte("Password"), context, session)
		if err != nil || !bytes.Equal(s.share, h(share)) {
			t.Fatalf("share %x %v", s.share, err)
		}
		return s
	}
	a := side("21b4f4bd9e64ed355c3eb676a28ebedaf6d8f17bdc365995b319097153044080", "1d13c89278cdadd826f6d8d7f887701430f8380ddc17611cdd6dc989ce0c9f32")
	b := side("848b0779ff415f0af4ea14df9dd1d3c29ac41d836c7808896c4eba19c51ac40a", "248cccf6d5cdc3646f0ad593f9e6cef4e69d4945f8372e623512ecea32185623")
	want := h("6e19b875f7a561d6b3ca3dbb9ef42ac55de3e717881018204b8922b4d5e53bb2aa82c300bea7b65d2b671da71922ddf6472301b79bc270adfa8bf413285f2263")
	for _, k := range [][2][]byte{{[]byte("a"), b.share}, {[]byte("b"), a.share}} {
		s := a
		if k[0][0] == 'b' {
			s = b
		}
		got, err := s.key(k[1], session, a.share, []byte("ADa"), b.share, []byte("ADb"))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("key %x %v", got, err)
		}
	}
}

func TestPairingCodeExpires(t *testing.T) {
	p := &pairing{}
	first := p.codes()[0]
	p.born = p.born.Add(-pairPeriod - time.Second)
	if c := p.codes(); len(c) != 2 || c[0] == first || c[1] != first {
		t.Error("the last code should work a little longer, for someone who is typing it")
	}
	p.born = p.born.Add(-pairPeriod - time.Second)
	for _, c := range p.codes() {
		if c == first {
			t.Error("an old code still works")
		}
	}
	p.born = p.born.Add(-3 * pairPeriod)
	if len(p.codes()) != 1 {
		t.Error("a code from long ago still works")
	}
}

func TestTicket(t *testing.T) {
	n := testNode(t, "A")
	addr, _ := start(t, n) // a real connection, because the server looks up who opened it
	open := func(ticket string) (int, string) {
		r, err := http.Post("http://"+addr+"/local/open", "", strings.NewReader(ticket))
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		body, _ := io.ReadAll(r.Body)
		return r.StatusCode, string(body)
	}
	good := n.store.ticket(n.id)
	if c, key := open(good); c != 200 || key != n.ownerKey {
		t.Fatal("a new ticket was refused: ", c)
	}
	old := n.store.sign(n.id, strconv.FormatInt(time.Now().Add(-ticketTime-time.Second).UnixNano(), 16))
	future := n.store.sign(n.id, strconv.FormatInt(time.Now().Add(time.Hour).UnixNano(), 16))
	for name, bad := range map[string]string{"used": good, "old": old, "future": future,
		"empty": "", "changed": "0" + n.store.ticket(n.id), "another run's": n.store.ticket(newID()),
		"foreign": testNode(t, "B").store.ticket(n.id)} {
		if c, _ := open(bad); c != 403 {
			t.Errorf("%s ticket: %d", name, c)
		}
	}
	r, w := httptest.NewRequest("GET", "http://localhost:3737/local", nil), httptest.NewRecorder()
	r.RemoteAddr = "127.0.0.1:5000"
	n.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Error("another user of this computer can read the pairing code: ", w.Code)
	}
}

func TestConnectionUser(t *testing.T) {
	const table = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:C350 0100007F:0E99 06 00000000:00000000 00:00000000 00000000     0        0 0
   1: 0100007F:C350 0100007F:0E98 01 00000000:00000000 00:00000000 00000000  1002        0 1
   2: 0100007F:C350 0100007F:0E99 01 00000000:00000000 00:00000000 00000000  1001        0 2
`
	const table6 = `   0: 00000000000000000000000001000000:C350 00000000000000000000000001000000:0E99 01 00000000:00000000 00:00000000 00000000  1003 0 1
`
	if uid, ok := connectionUser(table, "127.0.0.1:50000", "127.0.0.1:3737"); uid != 1001 || !ok {
		t.Error("IPv4: ", uid, ok)
	}
	if uid, ok := connectionUser(table6, "[::1]:50000", "[::1]:3737"); uid != 1003 || !ok {
		t.Error("IPv6: ", uid, ok)
	}
	if _, ok := connectionUser(table, "127.0.0.1:50001", "127.0.0.1:3737"); ok {
		t.Error("found a connection that does not exist")
	}
}

func TestOnlyNearby(t *testing.T) {
	for ip, want := range map[string]bool{"127.0.0.1": true, "192.168.1.9": true, "10.0.0.1": true, "::1": true,
		"fe80::1": true, "fd00::1": true, "8.8.8.8": false, "2606:4700::1": false, "::ffff:8.8.8.8": false} {
		if got := nearby(&net.TCPAddr{IP: net.ParseIP(ip), Port: 5000}); got != want {
			t.Errorf("%s: %v", ip, got)
		}
	}
}

// A host that turns bad must not run scripts on a member's own page.
func TestBadHost(t *testing.T) {
	evil, b := testNode(t, "E"), testNode(t, "B")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, k := range []string{"X-Key", "Cookie", "Authorization", "Referer", "User-Agent"} {
			if v := r.Header.Get(k); v != "" {
				t.Error("the host got what is for this computer only: ", k, v)
			}
		}
		if r.URL.Path == "/offer" && r.Header.Get("X-Token") != "token" {
			t.Error("the host did not get the token")
		}
		if r.URL.Path == "/get/redirect/0" {
			http.Redirect(w, r, "https://evil.example/", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Set-Cookie", "a=b")
		io.WriteString(w, "<script>alert(1)</script>")
	}), evil.cert)
	b.hub, b.member = nil, newMembership(ln.Addr().String(), evil.pairing.print)
	get := func(path string) *httptest.ResponseRecorder {
		r, w := httptest.NewRequest("GET", "http://localhost:3737"+path, nil), httptest.NewRecorder()
		r.RemoteAddr = "127.0.0.1:5000"
		b.ServeHTTP(w, r)
		return w
	}
	addr, _ := start(t, b)
	for _, path := range []string{"/join", "/offer"} {
		request(t, "POST", "http://"+addr+path, "x", "X-Key", b.ownerKey, "X-Token", "token",
			"Cookie", "session=secret", "Authorization", "Basic x", "Referer", "http://localhost:8080/")
	}
	h := get("/get/x/0").Header()
	if h.Get("Content-Disposition") != "attachment" || h.Get("Content-Type") != "application/octet-stream" || h.Get("Set-Cookie") != "" {
		t.Error("the host's page would open: ", h)
	}
	if h := get("/anything").Header(); !slices.Contains(h.Values("Content-Security-Policy"), "default-src 'none'; sandbox") {
		t.Error("the host's page could run scripts: ", h)
	}
	if c := get("/get/redirect/0").Code; c != 502 {
		t.Error("the host could lead away: ", c)
	}
	if w := get("/"); !strings.Contains(w.Body.String(), "<title>AllDrop") {
		t.Error("the start page came from the host")
	}
}

// A connection that breaks at the wrong moment must not lose an offer.
func TestOfferIsRepeated(t *testing.T) {
	_, to, id := setup(t, 1)
	to.listen("B")
	var again struct{ ID string }
	to.wait("offer", &again)
	if again.ID != id {
		t.Error("another offer came: ", again.ID)
	}
}

func TestDiscovery(t *testing.T) {
	if len(interfaces()) == 0 || runtime.GOOS != "linux" {
		t.Skip("no network to test on, or its firewall is unknown")
	}
	n := testNode(t, "Office PC")
	c, err := net.ListenPacket("udp4", ":0") // a free port
	if err != nil {
		t.Fatal(err)
	}
	n.port = c.LocalAddr().(*net.UDPAddr).Port
	c.Close()
	if err := n.answerSearches(); err != nil {
		t.Fatal(err)
	}
	if p := findHosts("other", n.port, time.Second, nil, false); len(p) != 1 || p[0].id != n.id || p[0].name != "Office PC" {
		t.Error("found: ", p)
	}
	if p := findHosts(n.id, n.port, 300*time.Millisecond, nil, true); len(p) != 0 {
		t.Error("a computer found itself: ", p)
	}
}

// The expected value was checked with a separate QR decoder.
func TestQR(t *testing.T) {
	q, err := encodeQR("https://192.168.1.20:3737/#code=ABC234")
	if err != nil {
		t.Fatal(err)
	}
	if h := fmt.Sprintf("%x", sha256.Sum256([]byte(q.svg())))[:16]; h != "bf6b2d592b7a4d21" {
		t.Error("the QR code changed; check it with a decoder: ", h)
	}
	if _, err := encodeQR(strings.Repeat("x", 107)); err == nil {
		t.Error("text that does not fit was accepted")
	}
}

func FuzzNames(f *testing.F) {
	f.Add("a/b\\c\u202e.txt")
	f.Fuzz(func(t *testing.T, s string) {
		n := cleanName(s)
		if n == "" || n == "." || n == ".." || strings.ContainsAny(n, "/\\\r\n\"") || len([]rune(n)) > maxName {
			t.Errorf("%q became %q", s, n)
		}
		if _, _, err := mime.ParseMediaType(disposition(n)); err != nil {
			t.Errorf("%q: %v", n, err)
		}
	})
}

// A program that takes the port after AllDrop has stopped must gain nothing
// from what an open page still sends.
func TestOwnerKeyEndsWithTheRun(t *testing.T) {
	first := testNode(t, "A")
	second := newNode("A", first.port, false, first.cert, openStore(first.store.path))
	if first.ownerKey == second.ownerKey {
		t.Fatal("the owner's key is the same in the next run")
	}
	addr, _ := start(t, second)
	if c, _ := request(t, "GET", "http://"+addr+"/local", "", "X-Key", first.ownerKey); c != 403 {
		t.Error("the last run's key still works: ", c)
	}
	if c, _ := request(t, "GET", "http://"+addr+"/local", "", "X-Key", second.ownerKey); c != 200 {
		t.Error("this run's key does not work: ", c)
	}
	data, _ := json.Marshal(second.store)
	if strings.Contains(string(data), second.ownerKey) {
		t.Error("the owner's key is saved")
	}
}

// A program that only says it is AllDrop must not get a ticket.
func TestInstanceMustProveItself(t *testing.T) {
	n := testNode(t, "A")
	port := func(addr string) int {
		_, p, _ := net.SplitHostPort(addr)
		i, _ := strconv.Atoi(p)
		return i
	}
	addr, _ := start(t, n)
	n.port = port(addr)
	if run := runsHere(n.port, openStore(n.store.path)).Run; run != n.id {
		t.Error("the same user's AllDrop was not recognized: ", run)
	}
	if run := runsHere(n.port, testNode(t, "B").store).Run; run != "" {
		t.Error("another user's AllDrop was believed")
	}
	fake := func(h http.HandlerFunc) int {
		s := httptest.NewServer(h)
		t.Cleanup(s.Close)
		return port(s.Listener.Addr().String())
	}
	for name, p := range map[string]int{
		"says so": fake(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", "AllDrop")
			w.WriteHeader(http.StatusNoContent)
		}),
		"makes up a proof": fake(func(w http.ResponseWriter, r *http.Request) {
			json.NewEncoder(w).Encode(instance{newID(), newID() + newID(), version})
		}),
		"passes on a real answer": fake(func(w http.ResponseWriter, r *http.Request) {
			_, body := request(t, "GET", "http://"+addr+r.URL.String(), "")
			io.WriteString(w, body)
		}),
	} {
		if run := runsHere(p, n.store).Run; run != "" {
			t.Errorf("a program that %s was believed", name)
		}
	}
}

func TestStoreKeepsTrust(t *testing.T) {
	path := t.TempDir() + "/keys.json"
	trusted := newID()
	os.WriteFile(path, []byte(`{"local":"`+newID()+`","trusted":["`+trusted+`"]}`), 0o600) // from v0.4.0
	s := openStore(path)
	if k := s.keys(); len(k) != 1 || k[0] != trusted {
		t.Error("an update made this computer forget the others: ", k)
	}
	if len(s.Secret) != 32 || openStore(path).Secret != s.Secret {
		t.Error("the secret was not made or not saved")
	}
}

// admit adds a device and gives it a name, without a connection.
func admit(h *hub, guest bool, from, name string) *device {
	r, w := httptest.NewRequest("POST", "/join", nil), httptest.NewRecorder()
	r.RemoteAddr = from
	h.admit(w, r, guest)
	var joined struct{ Token string }
	json.Unmarshal(w.Body.Bytes(), &joined)
	h.mu.Lock()
	defer h.mu.Unlock()
	d := h.devices[joined.Token]
	d.chosen, d.name = name, h.nameFor(d, name)
	d.events = make(chan []byte, 256)
	return d
}

func TestGuestsCannotPassForOthers(t *testing.T) {
	h := newHub(testLink, "ABC234")
	for _, c := range []struct {
		guest      bool
		name, want string
	}{
		{true, "Office PC", "Office PC (guest)"}, // also when the guest is first
		{false, "Office PC", "Office PC"},
		{false, "office pc", "office pc (2)"},
		{true, "OFFICE PC", "OFFICE PC (guest 2)"},
	} {
		if d := admit(h, c.guest, "10.0.0.9:5000", c.name); d.name != c.want {
			t.Errorf("%q became %q, want %q", c.name, d.name, c.want)
		}
	}
	// The guest code makes a guest; the key for members does not.
	for code, guest := range map[string]bool{h.code: true, h.memberKey: false} {
		h.close()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", "/join", strings.NewReader(code)))
		if w.Code != 200 || len(h.devices) != 1 {
			t.Fatal("join: ", w.Code)
		}
		for _, d := range h.devices {
			if d.guest != guest {
				t.Errorf("joined with %q: guest is %v", code, d.guest)
			}
		}
	}
}

func TestOffersAreLimited(t *testing.T) {
	h := newHub(testLink, "ABC234")
	to := admit(h, false, "10.0.0.1:5000", "Office PC")
	files := make([]file, maxFiles)
	for i := range files {
		files[i] = file{strings.Repeat("ç", maxName), 1}
	}
	body, _ := json.Marshal(map[string]any{"to": to.id, "files": files})
	offer := func(from *device) int {
		r, w := httptest.NewRequest("POST", "/offer", bytes.NewReader(body)), httptest.NewRecorder()
		r.Header.Set("X-Token", from.token)
		h.ServeHTTP(w, r)
		return w.Code
	}
	drain := func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		for len(to.events) > 0 {
			to.queued -= len(<-to.events)
		}
	}
	held := func() (sum int) {
		for _, t := range h.transfers {
			sum += t.held
		}
		return sum
	}
	// A receiver that does not read must not collect more and more.
	from := admit(h, true, "10.0.0.2:5000", "x")
	for range maxOffers {
		offer(from)
	}
	if to.queued == 0 || to.queued > maxQueue {
		t.Error("events waiting: ", to.queued)
	}
	drain()
	// Many devices at one address count together.
	for range 10 {
		d := admit(h, true, "10.0.0.2:5000", "x")
		for range maxOffers {
			offer(d)
			drain()
		}
	}
	if s := held(); s > maxHeld || s < maxHeld/2 {
		t.Error("one address holds: ", s)
	}
	// Many addresses are limited too, but your own computers can still send.
	for i := range 20 {
		d := admit(h, true, fmt.Sprintf("10.0.1.%d:5000", i), "x")
		for range maxOffers {
			offer(d)
			drain()
		}
	}
	if s := held(); s > maxHeldAll || s < maxHeldAll/2 {
		t.Error("all guests hold: ", s)
	}
	if c := offer(admit(h, false, "10.0.0.3:5000", "Laptop")); c != 200 {
		t.Error("guests keep a trusted computer from sending: ", c)
	}
}

// Requests from strangers must end by themselves.
func TestStrangersCannotHoldConnections(t *testing.T) {
	n := testNode(t, "A")
	for _, c := range []struct {
		method, path string
		code         int
	}{{"POST", "/put/x", 404}, {"POST", "/offer", 403}, {"GET", "/", 400}} {
		w := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		body := &countingReader{}
		r := httptest.NewRequest(c.method, "https://192.168.1.2:3737"+c.path, body)
		r.RemoteAddr, r.ContentLength = "192.168.1.9:5000", 1<<30
		n.ServeHTTP(w, r)
		if w.Code != c.code || w.deadline.IsZero() || body.read > 0 {
			t.Errorf("%s %s: status %d, deadline %v, %d bytes read", c.method, c.path, w.Code, w.deadline, body.read)
		}
	}
}

type deadlineRecorder struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (w *deadlineRecorder) SetReadDeadline(t time.Time) error { w.deadline = t; return nil }

type countingReader struct{ read int }

func (c *countingReader) Read(b []byte) (int, error) { c.read += len(b); return len(b), nil }

func TestConnectionsAreLimited(t *testing.T) {
	var l connLimit
	var free func()
	for i := range maxConnsAddr + 1 {
		f, ok := l.take("192.168.1.9:" + strconv.Itoa(5000+i))
		if ok != (i < maxConnsAddr) {
			t.Fatal("connection ", i, ok)
		}
		if ok {
			free = f
		}
	}
	free()
	free() // closing twice frees one place
	if l.total != maxConnsAddr-1 {
		t.Error("open: ", l.total)
	}
	for i := range 2 * maxConns {
		l.take(fmt.Sprintf("10.0.%d.%d:5000", i/250, i%250))
	}
	if l.total != maxConns {
		t.Error("all together: ", l.total)
	}
	if _, ok := l.take("127.0.0.1:5000"); !ok {
		t.Error("others lock the owner out")
	}
}

// Closed connections must make room again in the real server too.
func TestConnectionsAreFreed(t *testing.T) {
	ips := localIPs()
	if len(ips) == 0 {
		t.Skip("no network to test on")
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(ips[0], "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	n := testNode(t, "A")
	go serve(ln, n, n.cert)
	c := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	for i := range 2 * maxConnsAddr {
		r, err := c.Get("https://" + ln.Addr().String() + "/")
		if err != nil {
			t.Fatal("connection ", i, ": ", err)
		}
		r.Body.Close()
	}
}

// A website that shows our addresses as images must not use up the attempts to
// enter a code.
func TestWebsitesCannotUseUpAttempts(t *testing.T) {
	n := testNode(t, "A")
	addr, _ := start(t, n)
	base := "http://" + addr
	for range 2 * wrongPerMin {
		if c, _ := request(t, "GET", base+"/qr.svg?code=WRONG2", ""); c != 403 {
			t.Fatal("the QR code was shown: ", c)
		}
	}
	for _, site := range []string{"cross-site", "same-site"} {
		if c, _ := request(t, "GET", base+"/ping", "", "Sec-Fetch-Site", site); c != 403 {
			t.Error("another website got an answer: ", c)
		}
		if c, _ := request(t, "GET", base+"/", "", "Sec-Fetch-Site", site); c != 200 {
			t.Error("a link to the page does not work: ", c)
		}
	}
	_, body := request(t, "POST", base+"/join", n.hub.code)
	var joined struct{ Token string }
	json.Unmarshal([]byte(body), &joined)
	if c, svg := request(t, "GET", base+"/qr.svg?token="+joined.Token, "", "Sec-Fetch-Site", "same-origin"); c != 200 || !strings.Contains(svg, "<svg") {
		t.Error("the QR code is missing: ", c, body)
	}
	// Wrong guesses from its address do not lock out a member's owner.
	for range 2 * wrongPerMin {
		request(t, "POST", base+"/join", "WRONG2")
	}
	if c, _ := request(t, "POST", base+"/join", n.hub.memberKey); c != 200 {
		t.Error("a member's owner is locked out: ", c)
	}
}

// A guest who joins many times must not keep your own computers out.
func TestGuestsLeaveRoom(t *testing.T) {
	h := newHub(testLink, "ABC234")
	join := func(code string) int {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", "/join", strings.NewReader(code)))
		return w.Code
	}
	for range maxDevices {
		join(h.code)
	}
	if c := join(h.code); c != 503 {
		t.Error("guests are not limited: ", c)
	}
	if c := join(h.memberKey); c != 200 {
		t.Error("guests keep a trusted computer out: ", c)
	}
}

// Someone who answers searches with ever new IDs must not fill the memory.
func TestRefusedHostsAreForgotten(t *testing.T) {
	n := testNode(t, "A")
	n.refuse("old")
	n.refused["old"] = time.Now().Add(-refuseTime)
	n.refuse("new")
	if len(n.refused) != 1 || n.refused["new"].IsZero() {
		t.Error("remembered: ", n.refused)
	}
}

// Only the host takes long requests from the network.
func TestMemberReadsLittle(t *testing.T) {
	n := testNode(t, "A")
	n.hub, n.member = nil, newMembership("192.168.1.3:3737", [32]byte{})
	r, w := httptest.NewRequest("POST", "https://192.168.1.2:3737/offer", bytes.NewReader(make([]byte, maxBody+1))), httptest.NewRecorder()
	r.RemoteAddr = "192.168.1.9:5000"
	n.ServeHTTP(w, r)
	if w.Code != 400 {
		t.Error("a member read a long request of a stranger: ", w.Code)
	}
}

func TestOwnerChoosesHowPhonesConnect(t *testing.T) {
	n := testNode(t, "A")
	addr, _ := start(t, n)
	send := func(path, body, key string) int {
		c, _ := request(t, "POST", "http://"+addr+path, body, "X-Key", key)
		return c
	}
	if n.plain.Load() || !strings.HasPrefix(n.link(), "https:") {
		t.Fatal("not encrypted before the owner chose")
	}
	if c := send("/local/phones", "plain", "wrong"); c != 403 || n.plain.Load() {
		t.Error("anyone can turn the encryption off: ", c)
	}
	if c := send("/local/phones", "other", n.ownerKey); c != 400 {
		t.Error("an unknown choice was accepted: ", c)
	}
	for how, scheme := range map[string]string{"plain": "http://", "encrypted": "https://"} {
		if c := send("/local/phones", how, n.ownerKey); c != 204 || !strings.HasPrefix(n.link(), scheme) {
			t.Errorf("%s: %d, %s", how, c, n.link())
		}
		if got := openStore(n.store.path).phones(); got != how {
			t.Errorf("%s was not kept: %q", how, got)
		}
	}
}

// Without encryption, others may have seen the guest code and guests' tokens.
func TestEncryptionRenewsGuests(t *testing.T) {
	n := testNode(t, "A")
	addr, _ := start(t, n)
	base := "http://" + addr
	choose := func(how string) {
		if c, _ := request(t, "POST", base+"/local/phones", how, "X-Key", n.ownerKey); c != 204 {
			t.Fatal(how, c)
		}
	}
	join := func(code string) (int, string) {
		c, body := request(t, "POST", base+"/join", code)
		var d struct{ Token string }
		json.Unmarshal([]byte(body), &d)
		return c, d.Token
	}
	choose("plain")
	old := n.hub.guestCode()
	_, guest := join(old)
	_, member := join(n.hub.memberKey)
	choose("plain")
	if !n.hub.knows(guest) || n.hub.guestCode() != old {
		t.Error("the same choice again removed a guest")
	}
	choose("encrypted")
	if n.hub.knows(guest) || !n.hub.knows(member) {
		t.Error("guest still known: ", n.hub.knows(guest), ", member still known: ", n.hub.knows(member))
	}
	if c, _ := join(old); c != 401 {
		t.Error("the old code still works: ", c)
	}
	if c, _ := join(n.hub.guestCode()); c != 200 {
		t.Error("the new code does not work: ", c)
	}
}

func TestQuit(t *testing.T) {
	n := testNode(t, "A")
	ended := make(chan bool, 1)
	n.quit = func() { ended <- true }
	addr, _ := start(t, n)
	if c, _ := request(t, "POST", "http://"+addr+"/local/quit", "", "X-Key", "wrong"); c != 403 {
		t.Error("anyone can stop AllDrop: ", c)
	}
	if c, _ := request(t, "POST", "http://"+addr+"/local/quit", "", "X-Key", n.ownerKey); c != 204 {
		t.Error("the owner cannot stop AllDrop: ", c)
	}
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Error("AllDrop did not stop")
	}
}

func TestEndsWhenUnused(t *testing.T) {
	n := testNode(t, "A")
	if n.unused() {
		t.Error("ended before the page could open")
	}
	n.pageLeft = time.Now().Add(-closedTime - time.Second)
	if n.unused() {
		t.Error("did not wait for the first page")
	}
	n.redeem(n.store.ticket(n.id))
	if !n.unused() {
		t.Error("still runs long after its page was closed")
	}
	n.hub.pulls["x"] = &pull{}
	if n.unused() {
		t.Error("ended during a transfer")
	}
	delete(n.hub.pulls, "x")
	n.countPage(1)
	n.pageLeft = time.Now().Add(-time.Hour)
	if n.unused() {
		t.Error("ended while its page is open")
	}
}
