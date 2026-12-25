package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Every computer runs a node. Among the computers that know each other, one
// node hosts the hub. The others are members: they pass their own browser's
// requests on to the host. If the host leaves, a member takes over.
//
// Computers prove to each other that they belong together. The first time, the
// proof is a key that both derive from the pairing code that the person types
// (see cpace.go). The host then hands over its trust keys, and later meetings
// need no code. A proof is bound to the host's TLS certificate, so nobody in the
// middle can pass it on.
//
// Phones and guests use another code. It lets them in until the host stops,
// and never gives them the trust keys.

const (
	pledgeTime = 10 * time.Second
	refuseTime = 30 * time.Second
	ticketTime = 10 * time.Minute
	pageAgain  = 5 * time.Second // before the address opens another page
	closedTime = 2 * time.Minute // without a page, before the program ends
	maxKeys    = 32
	sweepEvery = 4 // searches; about 15 seconds
)

var (
	errRefused = errors.New("refused") // the other computer does not know us
	errBusy    = errors.New("busy")    // try again later
)

type node struct {
	id        string // tells this run apart from others
	ownerKey  string // lets the owner's browser in; worthless after this run
	name      string
	port      int
	plain     atomic.Bool // serve other devices' browsers without encryption
	cert      tls.Certificate
	store     *store
	openPage  func()            // shows the owner's page; nil if AllDrop must not open a browser
	pageAsked time.Time         // guarded by mu
	announced func(host string) // called on a change of role; "" means this node
	pairing   *pairing
	tickets   map[string]time.Time // used ones, guarded by mu

	mu        sync.Mutex
	hub       *hub        // set while hosting
	member    *membership // set while a member
	switching bool        // asking another host to take us
	pledge    time.Time   // until then we stay host, because someone joined
	found     []peer      // hosts that need a code
	refused   map[string]time.Time
	known     []peer    // from the last search; used by step only
	searches  int       // used by step only
	pages     int       // open pages in this computer's browser
	pageLeft  time.Time // when the last of them closed
	quit      func()    // ends the program

	picked   map[string]pickedFile // chosen outside the page, by ID
	waiting  []pickedFile          // those that the page has not offered yet
	pickedAt time.Time             // the last of them
	skipped  bool                  // some could not be used
	sendTo   string                // the name of the device that gets them, or "" to ask

	choosing sync.Mutex // the window to choose a folder is open
	keeping  sync.Mutex // a saved file gets its name

	stay    atomic.Bool // wait for files without a page
	standby []byte      // what the stand-in got when it joined; see standby.go

	updating sync.Mutex
	restart  func(program string) error // continues as the new version
}

type membership struct {
	name, addr, code string
	print            [32]byte
	client           *http.Client
	proxy            *httputil.ReverseProxy
	failures         int
}

func newNode(name string, port int, plain bool, cert tls.Certificate, s *store) *node {
	n := &node{id: newID(), ownerKey: newID(), name: name, port: port, cert: cert, store: s,
		refused: map[string]time.Time{}, tickets: map[string]time.Time{}, picked: map[string]pickedFile{}, announced: func(string) {},
		pairing: &pairing{print: sha256.Sum256(cert.Certificate[0])}, quit: func() { os.Exit(0) },
		restart: func(program string) error { return become(program, restartArgs(), justUpdated+"=1") }}
	n.plain.Store(plain)
	n.host()
	return n
}

// host makes this node the host. The caller holds n.mu, except in newNode.
func (n *node) host() {
	n.member = nil
	n.hub = newHub(n.link, newCode())
}

func (n *node) link() string {
	scheme := "https://"
	if n.plain.Load() {
		scheme = "http://"
	}
	ip := "127.0.0.1"
	if ips := localIPs(); len(ips) > 0 {
		ip = ips[0]
	}
	return scheme + net.JoinHostPort(ip, strconv.Itoa(n.port))
}

// Proofs

func prove(key []byte, role string, print [32]byte, nonce string) string {
	m := hmac.New(sha256.New, key)
	fmt.Fprintf(m, "alldrop2 %s %x %s", role, print, nonce)
	return hex.EncodeToString(m.Sum(nil))
}

func sameProof(a, b string) bool { return hmac.Equal([]byte(a), []byte(b)) }

// With a code, a member asks twice: first with its share, then with a proof.
type pairRequest struct {
	Nonce  string   `json:"nonce"`
	Share  []byte   `json:"share,omitempty"`
	ByCode bool     `json:"byCode"`
	Proofs []string `json:"proofs"` // one per key the member knows
}

// pairOffer answers a share, once for each code that is valid now. The proof
// lets the member check the host before it proves anything itself.
type pairOffer struct {
	Share []byte `json:"share"`
	Proof string `json:"proof"`
}

type pairReply struct {
	Name  string   `json:"name"`
	Key   int      `json:"key"` // which proof was right
	Proof string   `json:"proof"`
	Code  string   `json:"code"` // for the member's owner to join with
	Keys  []string `json:"keys,omitempty"`
}

// servePair lets another computer become our member.
func (n *node) servePair(w http.ResponseWriter, r *http.Request) {
	var req pairRequest
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req)
	if r.TLS == nil || err != nil || len(req.Nonce) != 32 || len(req.Proofs) > maxKeys ||
		(len(req.Proofs) == 0) != (req.ByCode && len(req.Share) == 32) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	n.mu.Lock()
	h := n.hub
	n.mu.Unlock()
	if h == nil {
		http.Error(w, "not a host", http.StatusConflict)
		return
	}

	print := n.pairing.print
	reply := pairReply{Name: n.name, Key: -1, Code: h.memberKey}
	code := ""
	if req.ByCode && len(req.Proofs) == 0 {
		if !n.pairing.guard.attempt(r.RemoteAddr) {
			http.Error(w, "too many wrong codes", http.StatusTooManyRequests)
			return
		}
		offers, err := n.pairing.offer(req.Nonce, req.Share)
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(offers)
		return
	}
	if req.ByCode {
		if code = n.pairing.finish(req.Nonce, req.Proofs[0]); code != "" {
			n.pairing.guard.right(r.RemoteAddr)
			reply.Key, reply.Keys = 0, n.store.keys()
		}
	} else {
		for _, k := range n.store.keys() {
			for i, p := range req.Proofs {
				if sameProof(p, prove([]byte(k), "member", print, req.Nonce)) {
					reply.Key, reply.Proof = i, prove([]byte(k), "host", print, req.Nonce)
				}
			}
		}
	}
	if reply.Key < 0 {
		http.Error(w, "unknown computer", http.StatusUnauthorized)
		return
	}

	// Two hosts that ask each other at the same moment must not both give way.
	n.mu.Lock()
	ok := n.hub == h && !n.switching
	if ok {
		n.pledge = time.Now().Add(pledgeTime)
	}
	n.mu.Unlock()
	if !ok {
		http.Error(w, "changing roles", http.StatusConflict)
		return
	}
	if code != "" && !n.pairing.used(code) {
		http.Error(w, "the code was just used", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(reply)
}

// together is what computers that belong together tell each other while they
// are connected. The keys go both ways: otherwise a host would not know the
// computers that its member knew before, and could not join them later.
type together struct {
	Code   string   `json:"code,omitempty"` // proves that the member was let in
	Keys   []string `json:"keys"`
	People []person `json:"people,omitempty"`
}

func (n *node) serveTogether(w http.ResponseWriter, r *http.Request) {
	n.mu.Lock()
	h := n.hub
	n.mu.Unlock()
	if h == nil {
		http.Error(w, "not a host", http.StatusConflict)
		return
	}
	var req together
	if r.TLS == nil || json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&req) != nil ||
		!hmac.Equal([]byte(req.Code), []byte(h.memberKey)) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	n.store.trust(req.Keys)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(together{Keys: n.store.keys(),
		People: append([]person{{ID: n.store.computer(), Name: n.store.name(n.name)}}, h.people()...)})
}

// keepTogether exchanges keys and names with the host. Versions up to v0.10.1
// do not know this request. It returns false if the host does not know us any
// more: AllDrop was restarted there, and answers as if nothing had happened.
func (n *node) keepTogether(m *membership) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	body, _ := json.Marshal(together{Code: m.code, Keys: n.store.keys()})
	r, err := http.NewRequestWithContext(ctx, "POST", "https://"+m.addr+"/together", bytes.NewReader(body))
	if err != nil {
		return true
	}
	res, err := m.client.Do(r)
	if err != nil {
		return true
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusForbidden {
		return false
	}
	var host together
	if res.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&host) != nil {
		return true
	}
	n.store.trust(host.Keys)
	for i := range host.People {
		host.People[i].Addr = ""
	}
	if len(host.People) > 0 {
		host.People[0].Addr = m.addr // the host itself comes first
	}
	n.store.remember(host.People)
	return true
}

// join asks the host at addr to take this node as a member. With an empty code
// it uses the trust keys.
func (n *node) join(addr, code string) error {
	n.mu.Lock()
	if n.switching || n.member != nil || time.Now().Before(n.pledge) {
		n.mu.Unlock()
		return errBusy
	}
	n.switching = true
	n.mu.Unlock()
	m, keys, err := n.ask(addr, code)
	n.mu.Lock()
	n.switching = false
	if err != nil {
		n.mu.Unlock()
		return err
	}
	old := n.hub
	n.hub, n.member, n.found = nil, m, nil
	n.mu.Unlock()
	old.close()
	n.store.trust(keys)
	n.keepTogether(m)
	n.announced(m.name)
	return nil
}

func (n *node) ask(addr, code string) (*membership, []string, error) {
	// Look at the certificate first, because the proof depends on it.
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 3 * time.Second}, Config: &tls.Config{InsecureSkipVerify: true}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	print := sha256.Sum256(c.(*tls.Conn).ConnectionState().PeerCertificates[0].Raw)
	c.Close()
	if print == n.pairing.print {
		return nil, nil, errors.New("this is the same computer")
	}

	m := newMembership(addr, print)
	ctx, cancel = context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req := pairRequest{Nonce: newID(), ByCode: strings.TrimSpace(code) != ""}
	secrets := [][]byte{}
	if code = tidyCode(code); code != "" {
		if len(code) != codeLength {
			return nil, nil, errRefused
		}
		k, err := m.agree(ctx, code, req.Nonce)
		if err != nil {
			return nil, nil, err
		}
		secrets = append(secrets, k)
	} else {
		for _, k := range n.store.keys() {
			secrets = append(secrets, []byte(k))
		}
	}
	for _, s := range secrets {
		req.Proofs = append(req.Proofs, prove(s, "member", print, req.Nonce))
	}
	var reply pairReply
	if err := m.pair(ctx, req, &reply); err != nil {
		return nil, nil, err
	}
	// The host must know the secret too. Otherwise it only pretends. With a code,
	// agree has checked that already.
	if code == "" && (reply.Key < 0 || reply.Key >= len(secrets) ||
		!sameProof(reply.Proof, prove(secrets[reply.Key], "host", print, req.Nonce))) {
		return nil, nil, errRefused
	}
	m.name, m.code = shortName(reply.Name), reply.Code
	return m, reply.Keys, nil
}

// pair sends one request to the host and reads its answer.
func (m *membership) pair(ctx context.Context, req pairRequest, answer any) error {
	body, _ := json.Marshal(req)
	r, err := http.NewRequestWithContext(ctx, "POST", "https://"+m.addr+"/pair", bytes.NewReader(body))
	if err != nil {
		return err
	}
	res, err := m.client.Do(r)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusOK:
		return json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(answer)
	case http.StatusUnauthorized, http.StatusTooManyRequests:
		return errRefused
	default:
		return errBusy
	}
}

// agree derives a key from the code, together with the host. A host that does
// not know the code learns only that its guesses were wrong.
func (m *membership) agree(ctx context.Context, code, nonce string) ([]byte, error) {
	side, err := newCPace(code, pairContext(m.print), []byte(nonce))
	if err != nil {
		return nil, err
	}
	var offers []pairOffer
	if err := m.pair(ctx, pairRequest{Nonce: nonce, ByCode: true, Share: side.share}, &offers); err != nil {
		return nil, err
	}
	for _, o := range offers[:min(len(offers), 2)] { // each one is a guess, so take no more
		k, err := side.pairKey(o.Share, nonce, side.share, o.Share)
		if err == nil && sameProof(o.Proof, prove(k, "host", m.print, nonce)) {
			return k, nil
		}
	}
	return nil, errRefused
}

// newMembership prepares connections that accept only one certificate.
func newMembership(addr string, print [32]byte) *membership {
	t := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSHandshakeTimeout: 5 * time.Second,
		IdleConnTimeout:     time.Minute,
		DisableCompression:  true,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, // replaced by the stricter check below
			VerifyConnection: func(s tls.ConnectionState) error {
				if sha256.Sum256(s.PeerCertificates[0].Raw) != print {
					return errors.New("the certificate changed")
				}
				return nil
			},
		},
	}
	target := &url.URL{Scheme: "https", Host: addr}
	return &membership{addr: addr, print: print,
		client: &http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		proxy: &httputil.ReverseProxy{
			Transport:     t,
			FlushInterval: -1,
			Rewrite: func(p *httputil.ProxyRequest) {
				p.SetURL(target)
				p.Out.Host = addr
				// Browsers send the cookies of every program on this computer to
				// us too, and the owner's key is for this computer only. So pass on
				// only what the host needs.
				h := http.Header{"User-Agent": {""}} // empty: do not send one
				for _, k := range []string{"Accept", "Content-Type", "X-Token"} {
					if v := p.In.Header.Values(k); len(v) > 0 {
						h[k] = v
					}
				}
				p.Out.Header = h
			},
			// The page here comes from this computer. Whatever the host sends
			// must not become a page or lead away.
			ModifyResponse: func(r *http.Response) error {
				if r.StatusCode >= 300 && r.StatusCode < 400 {
					return errors.New("unexpected redirect")
				}
				r.Header.Del("Set-Cookie")
				r.Header.Del("Refresh")
				r.Header.Set("Content-Security-Policy", "default-src 'none'; sandbox")
				if strings.HasPrefix(r.Request.URL.Path, "/get/") && r.StatusCode == http.StatusOK {
					r.Header.Set("Content-Type", "application/octet-stream")
					if !strings.HasPrefix(r.Header.Get("Content-Disposition"), "attachment") {
						r.Header.Set("Content-Disposition", "attachment")
					}
				}
				return nil
			},
			ErrorLog: log.New(io.Discard, "", 0),
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
				http.Error(w, "the host does not answer", http.StatusBadGateway)
			},
		}}
}

func (m *membership) alive() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	r, _ := http.NewRequestWithContext(ctx, "GET", "https://"+m.addr+"/ping", nil)
	res, err := m.client.Do(r)
	if err != nil {
		return false
	}
	res.Body.Close()
	return res.StatusCode == http.StatusNoContent
}

// run keeps the computers together until the program ends.
func (n *node) run() {
	for {
		time.Sleep(2*time.Second + rand.N(time.Second)) // varied, so that two nodes do not collide forever
		n.step()
	}
}

func (n *node) step() {
	n.mu.Lock()
	m := n.member
	n.mu.Unlock()
	if m != nil {
		if m.alive() {
			m.failures = 0
			if n.keepTogether(m) {
				return
			}
		} else if m.failures++; m.failures < 2 {
			return
		}
		n.leave()
		n.searches = 0 // look everywhere at once
	}

	var found []peer
	n.mu.Lock()
	h := n.hub
	n.mu.Unlock()
	if h != nil {
		n.store.remember(h.people())
	}
	alone := h != nil && !h.busy()
	n.known = findHosts(n.id, n.port, time.Second, n.known, alone && n.searches%sweepEvery == 0)
	n.searches++
	for _, p := range n.known {
		n.mu.Lock()
		busy, wait := n.hub == nil || n.hub.busy(), time.Since(n.refused[p.id]) < refuseTime
		n.mu.Unlock()
		if !busy && !wait {
			err := n.join(p.addr, "")
			if err == nil {
				return
			}
			if errors.Is(err, errRefused) {
				n.refuse(p.id)
				wait = true
			}
		}
		if wait {
			found = append(found, p)
		}
	}
	if alone && n.rejoin() {
		return
	}
	n.mu.Lock()
	if n.member == nil {
		n.found = found
	}
	n.mu.Unlock()
}

// rejoin tries the hosts that this computer was a member of, where they were
// last. Some networks and firewalls block the search but not the connection;
// without this, the owner would have to enter address and code every time.
func (n *node) rejoin() bool {
	for _, p := range n.store.people() {
		n.mu.Lock()
		wait := time.Since(n.refused[p.Addr]) < refuseTime
		n.mu.Unlock()
		if p.Addr == "" || wait || slices.ContainsFunc(n.known, func(k peer) bool { return k.addr == p.Addr }) {
			continue
		}
		// Look first: while join waits for an answer, nobody can join us.
		c, err := net.DialTimeout("tcp", p.Addr, time.Second)
		if err != nil {
			continue
		}
		c.Close()
		switch err := n.join(p.Addr, ""); {
		case err == nil:
			return true
		case errors.Is(err, errRefused):
			n.refuse(p.Addr)
		}
	}
	return false
}

// refuse notes that a host does not know us, and forgets old notes.
func (n *node) refuse(id string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for k, t := range n.refused {
		if time.Since(t) >= refuseTime {
			delete(n.refused, k)
		}
	}
	n.refused[id] = time.Now()
}

// leave returns from member to host.
func (n *node) leave() {
	n.mu.Lock()
	n.host()
	n.mu.Unlock()
	n.announced("")
}

func (n *node) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Only answer to an IP address or localhost, and only to our own page, so
	// that a website open in the same browser cannot talk to AllDrop.
	scheme := "http://"
	if r.TLS != nil {
		scheme = "https://"
	}
	origin, site := r.Header.Get("Origin"), r.Header.Get("Sec-Fetch-Site")
	foreign := origin != "" && origin != scheme+r.Host ||
		(site == "cross-site" || site == "same-site") && r.URL.Path != "/" // a link to our page is fine
	if !hostAllowed(r.Host) || foreign {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy",
		"default-src 'self'; img-src 'self' data:; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'")

	n.mu.Lock()
	h, m := n.hub, n.member
	n.mu.Unlock()
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	local := net.ParseIP(ip).IsLoopback()
	if r.ContentLength != 0 {
		// Only uploads may take long, and only once servePut knows them. Others
		// must not hold a connection open.
		rc := http.NewResponseController(w)
		rc.SetReadDeadline(time.Now().Add(15 * time.Second))
		limit := int64(maxBody)
		switch upload := strings.HasPrefix(r.URL.Path, "/put/"); {
		case r.Method != "POST":
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		case upload && m != nil && local:
			rc.SetReadDeadline(time.Time{}) // the host checks it
			limit = 0
		case upload:
			limit = 0
		case r.URL.Path == "/local/pick" && local:
			limit = maxOffer // many paths
		case r.URL.Path == "/offer":
			if h != nil && !h.knows(r.Header.Get("X-Token")) {
				http.Error(w, "unknown device", http.StatusForbidden)
				return
			}
			if h != nil || local { // a member only sends strangers on to the host
				limit = maxOffer
			}
		}
		if limit > 0 {
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
			if err != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			rc.SetReadDeadline(time.Time{})
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
	}
	if local && r.URL.Path == "/events" && !n.fromOwner(r) { // only the stand-in shows the key here
		n.countPage(1)
		defer n.countPage(-1)
	}
	if local && r.TLS == nil && r.URL.Path == "/events" { // this computer's own page, not a member
		q := r.URL.Query()
		q.Set("computer", n.store.computer())
		r.URL.RawQuery = q.Encode()
	}
	switch {
	case r.URL.Path == "/pair" && r.Method == "POST":
		n.servePair(w, r)
	case r.URL.Path == "/together" && r.Method == "POST":
		n.serveTogether(w, r)
	case r.URL.Path == "/ping":
		w.Header().Set("Server", "AllDrop")
		if h == nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case !local && m != nil:
		// A phone may still have this computer's link. Send it to the host.
		http.Redirect(w, r, "https://"+m.addr+"/", http.StatusTemporaryRedirect)
	case !local && r.TLS == nil && !n.plain.Load():
		http.Redirect(w, r, "https://"+r.Host+"/", http.StatusTemporaryRedirect)
	case local && strings.HasPrefix(r.URL.Path, "/local"):
		n.serveLocal(w, r)
	case local && r.URL.Path == "/join" && n.fromOwner(r):
		// The owner of this computer needs no code.
		if r.URL.RawQuery != "standby" {
			if joined := n.takeStandby(); joined != nil {
				w.Header().Set("Content-Type", "application/json")
				w.Write(joined)
				return
			}
		}
		if m == nil {
			h.admit(w, r, false)
			return
		}
		r.Body = io.NopCloser(strings.NewReader(m.code))
		r.ContentLength = int64(len(m.code))
		m.proxy.ServeHTTP(w, r)
	case m != nil && r.URL.Path != "/":
		m.proxy.ServeHTTP(w, r)
	case m != nil:
		servePage(w, r)
	default:
		h.ServeHTTP(w, r)
	}
}

func answer(w http.ResponseWriter, err error) {
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (n *node) countPage(change int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.pages += change
	n.pageLeft = time.Now()
}

// unused reports whether this computer's page has been closed for a while and
// no files pass through. Before the page opens for the first time, it waits
// for as long as the link to it works.
func (n *node) unused() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	wait := closedTime
	if n.pageLeft.IsZero() {
		n.pageLeft = time.Now()
	}
	if len(n.tickets) == 0 {
		wait = ticketTime
	}
	return !n.stay.Load() && n.pages == 0 && time.Since(n.pageLeft) > wait && (n.hub == nil || !n.hub.sending())
}

// quitWhenUnused ends a program that has no window of its own to close.
func (n *node) quitWhenUnused() {
	for !n.unused() {
		time.Sleep(5 * time.Second)
	}
	n.quit()
}

func (n *node) fromOwner(r *http.Request) bool {
	return hmac.Equal([]byte(r.Header.Get("X-Key")), []byte(n.ownerKey)) && fromSameUser(r)
}

// instance is how a running AllDrop answers a second start by the same user.
type instance struct {
	Run     string `json:"run"`
	Proof   string `json:"proof"`
	Version string `json:"version"`
}

// proveInstance includes the port, so that a program on one port cannot pass on
// the answer of a real AllDrop on another.
func (s *store) proveInstance(port int, run, nonce string) string {
	return prove([]byte(s.Secret), "instance", [32]byte{}, fmt.Sprintf("%d %s %s", port, run, nonce))
}

// ticket makes a short-lived pass for the owner's browser. The program puts it
// in the page's address, where the owner's key could be seen by other users of
// this computer or stay in the browser's history. Others may see the ticket too,
// so it must reach us only in ways that they cannot use: see fromSameUser and
// openBrowser. Only the run that it was made for accepts it.
func (s *store) ticket(run string) string {
	return s.sign(run, strconv.FormatInt(time.Now().UnixNano(), 16))
}

func (s *store) sign(run, t string) string {
	return t + "-" + prove([]byte(s.Secret), "ticket", [32]byte{}, run+" "+t)
}

// redeem accepts each ticket once.
func (n *node) redeem(ticket string) bool {
	t, _, _ := strings.Cut(ticket, "-")
	ns, err := strconv.ParseInt(t, 16, 64)
	age := time.Since(time.Unix(0, ns))
	if err != nil || age < 0 || age > ticketTime || !sameProof(ticket, n.store.sign(n.id, t)) {
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for k, used := range n.tickets {
		if time.Since(used) > ticketTime {
			delete(n.tickets, k)
		}
	}
	_, used := n.tickets[t]
	n.tickets[t] = time.Now()
	return !used
}

// serveOpenPage is for an owner who typed the address: the program opens their
// page like at its start. The answer holds neither key nor ticket, because
// other users and programs on this computer can ask too. All they get is a
// window on the owner's screen, and only now and then.
func (n *node) serveOpenPage(w http.ResponseWriter, r *http.Request) {
	if n.openPage == nil || !fromSameUser(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	n.mu.Lock()
	soon := time.Since(n.pageAsked) < pageAgain
	if !soon {
		n.pageAsked = time.Now()
	}
	n.mu.Unlock()
	if !soon { // a double click opens one page
		go n.openPage()
	}
	w.WriteHeader(http.StatusNoContent)
}

// serveLocal tells the owner's page about other computers and connects to them.
func (n *node) serveLocal(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path == "/local/open" && r.Method == "POST" {
		ticket, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 256))
		// Check who asks first, so that another user cannot use up the ticket.
		if !fromSameUser(r) || !n.redeem(string(ticket)) {
			http.Error(w, "this link has expired", http.StatusForbidden)
			return
		}
		io.WriteString(w, n.ownerKey)
		return
	}
	if r.URL.Path == "/local/instance" && r.Method == "GET" {
		nonce := r.URL.Query().Get("nonce")
		if len(nonce) != 32 {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(instance{n.id, n.store.proveInstance(n.port, n.id, nonce), version})
		return
	}
	if r.URL.Path == "/local/page" && r.Method == "POST" {
		n.serveOpenPage(w, r)
		return
	}
	if r.URL.Path == "/local/pick" && r.Method == "POST" {
		n.servePick(w, r)
		return
	}
	if !n.fromOwner(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.URL.Path == "/local/quit" && r.Method == "POST" {
		w.WriteHeader(http.StatusNoContent)
		time.AfterFunc(300*time.Millisecond, n.quit) // after the answer
		return
	}
	if r.URL.Path == "/local/update" && r.Method == "POST" {
		n.serveUpdate(w, r)
		return
	}
	if r.URL.Path == "/local/taken" && r.Method == "POST" {
		n.serveTaken(w)
		return
	}
	if r.URL.Path == "/local/put" && r.Method == "POST" {
		n.servePutPicked(w, r)
		return
	}
	if r.URL.Path == "/local/save" && r.Method == "POST" {
		n.serveSave(w, r)
		return
	}
	if r.URL.Path == "/local/folder" && r.Method == "POST" {
		n.serveFolder(w, r)
		return
	}
	if r.URL.Path == "/local/show" && r.Method == "POST" {
		n.serveOpenFolder(w)
		return
	}
	if r.URL.Path == "/local/note" && r.Method == "POST" {
		text, _ := io.ReadAll(r.Body)
		answer(w, showNote(printable(string(text))))
		return
	}
	if r.URL.Path == "/local/shortcuts" && r.Method == "POST" {
		how, _ := io.ReadAll(r.Body)
		answer(w, setShortcuts(string(how), n.store))
		return
	}
	if r.URL.Path == "/local/icon" && r.Method == "POST" {
		var icon personIcon
		if json.NewDecoder(r.Body).Decode(&icon) != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		answer(w, addPersonIcon(icon, n.store))
		return
	}
	if r.URL.Path == "/local/autostart" && r.Method == "POST" {
		how, _ := io.ReadAll(r.Body)
		on := string(how) == "on"
		err := setAutostart(on)
		if err == nil {
			n.stay.Store(on)
		}
		answer(w, err)
		return
	}
	if r.URL.Path == "/local/name" && r.Method == "POST" {
		name, _ := io.ReadAll(r.Body)
		n.store.setName(shortName(string(name)))
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.URL.Path == "/local/forget" && r.Method == "POST" {
		id, _ := io.ReadAll(r.Body)
		n.store.forget(string(id))
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.URL.Path == "/local/phones" && r.Method == "POST" {
		body, _ := io.ReadAll(r.Body)
		how := string(body)
		n.mu.Lock()
		h := n.hub
		n.mu.Unlock()
		if how != "plain" && how != "encrypted" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		n.store.setPhones(how)
		if n.plain.Swap(how == "plain") && how == "encrypted" && h != nil {
			h.renewGuests()
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method == "GET" {
		type entry struct {
			Name string `json:"name"`
			Addr string `json:"addr"`
		}
		state := struct {
			Name   string  `json:"name"`
			Host   string  `json:"host"`   // set while a member
			Code   string  `json:"code"`   // set while hosting, like the rest
			Addr   string  `json:"addr"`   // for computers that do not find this one
			Print  string  `json:"print"`  // of the certificate that phones warn about
			Phones string  `json:"phones"` // "plain", "encrypted", or "" to ask the owner
			Found  []entry `json:"found"`

			People []person `json:"people"` // everyone who was connected once

			Files     []pickedFile `json:"files"`     // chosen outside the page
			Skipped   bool         `json:"skipped"`   // some of them could not be used
			System    string       `json:"system"`    // "windows", "darwin" or "linux"
			To        string       `json:"to"`        // the name of the device that gets the files, or ""
			Shortcuts string       `json:"shortcuts"` // "on", "off", or "" if impossible
			Autostart bool         `json:"autostart"`
			Icons     []string     `json:"icons"` // names of the devices that have an icon
			Place     string       `json:"place"` // of saved files: "documents", "desktop" or "other"
			Path      string       `json:"path"`  // of the same folder
			Version   string       `json:"version"`
			Updates   bool         `json:"updates"` // AllDrop can look for new versions
		}{Name: n.name, Found: []entry{}, People: append([]person{}, n.store.people()...), Files: []pickedFile{}, System: runtime.GOOS,
			Autostart: hasAutostart(), Icons: n.store.iconNames(), Version: version, Updates: canUpdate()}
		state.Place, state.Path = n.store.saveFolder()
		if installed() != "" {
			state.Shortcuts = "off"
			if hasShortcuts() {
				state.Shortcuts = "on"
			}
		}
		n.mu.Lock()
		if n.member != nil {
			state.Host = n.member.name
		} else {
			state.Code = n.pairing.codes()[0]
			state.Print, state.Phones = fingerprint(n.cert), n.store.phones()
			if n.plain.Load() {
				state.Phones = "plain" // perhaps by the -http option
			}
			if ips := localIPs(); len(ips) > 0 {
				state.Addr = ips[0]
				if n.port != defaultPort {
					state.Addr = net.JoinHostPort(ips[0], strconv.Itoa(n.port))
				}
			}
		}
		state.Files, state.Skipped, state.To = append(state.Files, n.waiting...), n.skipped, n.sendTo
		for _, p := range n.found {
			state.Found = append(state.Found, entry{p.name, p.addr})
		}
		n.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(state)
		return
	}
	var req struct{ Addr, Code string }
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req) != nil || strings.TrimSpace(req.Code) == "" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	addr := strings.TrimSpace(req.Addr)
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, strconv.Itoa(n.port))
	}
	err := errBusy
	for i := 0; i < 8 && errors.Is(err, errBusy); i++ { // the regular search may be in the way
		if i > 0 {
			time.Sleep(500*time.Millisecond + rand.N(500*time.Millisecond))
		}
		err = n.join(addr, req.Code)
	}
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, errRefused):
		http.Error(w, "wrong code", http.StatusUnauthorized)
	default:
		http.Error(w, "no answer", http.StatusBadGateway)
	}
}
