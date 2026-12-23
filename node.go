package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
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
	"strconv"
	"strings"
	"sync"
	"time"
)

// Every computer runs a node. Among the computers that know each other, one
// node hosts the hub. The others are members: they pass their own browser's
// requests on to the host. If the host leaves, a member takes over.
//
// Computers prove to each other that they belong together. The first time, the
// proof is the join code that the person types. The host then hands over its
// trust keys, and later meetings need no code. A proof is bound to the host's
// TLS certificate, so nobody in the middle can pass it on.

const (
	codeRounds = 1_000_000 // makes guessing a code from a captured proof slow
	pledgeTime = 10 * time.Second
	refuseTime = 30 * time.Second
	maxKeys    = 32
)

var (
	errRefused = errors.New("refused") // the other computer does not know us
	errBusy    = errors.New("busy")    // try again later
)

type node struct {
	id        string // tells this run apart from others during discovery
	name      string
	port      int
	plain     bool // serve other devices' browsers without encryption
	cert      tls.Certificate
	store     *store
	announced func(host string) // called on a change of role; "" means this node

	mu        sync.Mutex
	hub       *hub          // set while hosting
	slowCode  func() []byte // the code, strengthened
	member    *membership   // set while a member
	switching bool          // asking another host to take us
	pledge    time.Time     // until then we stay host, because someone joined
	found     []peer        // hosts that need a code
	refused   map[string]time.Time
}

type membership struct {
	name, addr, code string
	print            [32]byte
	client           *http.Client
	proxy            *httputil.ReverseProxy
	failures         int
}

func newNode(name string, port int, plain bool, cert tls.Certificate, s *store) *node {
	n := &node{id: newID(), name: name, port: port, plain: plain, cert: cert, store: s,
		refused: map[string]time.Time{}, announced: func(string) {}}
	n.host()
	return n
}

// host makes this node the host. The caller holds n.mu, except in newNode.
func (n *node) host() {
	code := newCode()
	n.member = nil
	n.hub = newHub(n.link, code)
	n.slowCode = sync.OnceValue(func() []byte { return strengthen(code, sha256.Sum256(n.cert.Certificate[0])) })
}

func (n *node) link() string {
	scheme := "https://"
	if n.plain {
		scheme = "http://"
	}
	ip := "127.0.0.1"
	if ips := localIPs(); len(ips) > 0 {
		ip = ips[0]
	}
	return scheme + net.JoinHostPort(ip, strconv.Itoa(n.port))
}

// Proofs

func strengthen(code string, print [32]byte) []byte {
	k, err := pbkdf2.Key(sha256.New, code, print[:], codeRounds, 32)
	if err != nil {
		panic(err)
	}
	return k
}

func prove(key []byte, role string, print [32]byte, nonce string) string {
	m := hmac.New(sha256.New, key)
	fmt.Fprintf(m, "alldrop2 %s %x %s", role, print, nonce)
	return hex.EncodeToString(m.Sum(nil))
}

func sameProof(a, b string) bool { return hmac.Equal([]byte(a), []byte(b)) }

type pairRequest struct {
	Nonce  string   `json:"nonce"`
	ByCode bool     `json:"byCode"`
	Proofs []string `json:"proofs"` // one per key the member knows
}

type pairReply struct {
	Name  string   `json:"name"`
	Key   int      `json:"key"` // which proof was right
	Proof string   `json:"proof"`
	Code  string   `json:"code"`
	Keys  []string `json:"keys,omitempty"`
}

// servePair lets another computer become our member.
func (n *node) servePair(w http.ResponseWriter, r *http.Request) {
	var req pairRequest
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req)
	if r.TLS == nil || err != nil || len(req.Nonce) != 32 || len(req.Proofs) == 0 || len(req.Proofs) > maxKeys {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	n.mu.Lock()
	h, slow := n.hub, n.slowCode
	n.mu.Unlock()
	if h == nil {
		http.Error(w, "not a host", http.StatusConflict)
		return
	}

	print := sha256.Sum256(n.cert.Certificate[0])
	reply := pairReply{Name: n.name, Key: -1, Code: h.guard.code}
	if req.ByCode {
		if !h.guard.allowed(r.RemoteAddr) {
			http.Error(w, "too many wrong codes", http.StatusTooManyRequests)
			return
		}
		key := slow()
		if sameProof(req.Proofs[0], prove(key, "member", print, req.Nonce)) {
			reply.Key, reply.Proof = 0, prove(key, "host", print, req.Nonce)
			reply.Keys = n.store.keys()
		} else {
			h.guard.failed(r.RemoteAddr)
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
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(reply)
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
	if print == sha256.Sum256(n.cert.Certificate[0]) {
		return nil, nil, errors.New("this is the same computer")
	}

	secrets := [][]byte{}
	if code != "" {
		secrets = append(secrets, strengthen(strings.ToUpper(strings.TrimSpace(code)), print))
	} else {
		for _, k := range n.store.keys() {
			secrets = append(secrets, []byte(k))
		}
	}
	req := pairRequest{Nonce: newID(), ByCode: code != ""}
	for _, s := range secrets {
		req.Proofs = append(req.Proofs, prove(s, "member", print, req.Nonce))
	}
	body, _ := json.Marshal(req)
	m := newMembership(addr, print)
	ctx, cancel = context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	hr, err := http.NewRequestWithContext(ctx, "POST", "https://"+addr+"/pair", bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	res, err := m.client.Do(hr)
	if err != nil {
		return nil, nil, err
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusTooManyRequests:
		return nil, nil, errRefused
	default:
		return nil, nil, errBusy
	}
	var reply pairReply
	if err := json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&reply); err != nil {
		return nil, nil, err
	}
	// The host must know the secret too. Otherwise it only pretends.
	if reply.Key < 0 || reply.Key >= len(secrets) ||
		!sameProof(reply.Proof, prove(secrets[reply.Key], "host", print, req.Nonce)) {
		return nil, nil, errRefused
	}
	m.name, m.code = shortName(reply.Name), reply.Code
	return m, reply.Keys, nil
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
				p.Out.Header.Del("Origin") // already checked here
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
			return
		}
		if m.failures++; m.failures < 2 {
			return
		}
		n.leave()
	}

	var found []peer
	for _, p := range findHosts(n.id, n.port, time.Second) {
		n.mu.Lock()
		busy, wait := n.hub == nil || n.hub.busy(), time.Since(n.refused[p.id]) < refuseTime
		n.mu.Unlock()
		if !busy && !wait {
			err := n.join(p.addr, "")
			if err == nil {
				return
			}
			if errors.Is(err, errRefused) {
				n.mu.Lock()
				n.refused[p.id] = time.Now()
				n.mu.Unlock()
				wait = true
			}
		}
		if wait {
			found = append(found, p)
		}
	}
	n.mu.Lock()
	if n.member == nil {
		n.found = found
	}
	n.mu.Unlock()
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
	origin := r.Header.Get("Origin")
	if !hostAllowed(r.Host) || origin != "" && origin != scheme+r.Host {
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
	switch {
	case r.URL.Path == "/pair" && r.Method == "POST":
		n.servePair(w, r)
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
	case !local && r.TLS == nil && !n.plain:
		http.Redirect(w, r, "https://"+r.Host+"/", http.StatusTemporaryRedirect)
	case local && strings.HasPrefix(r.URL.Path, "/local"):
		n.serveLocal(w, r)
	case local && r.URL.Path == "/join" && n.fromOwner(r):
		// The owner of this computer needs no code.
		if m == nil {
			h.admit(w, r)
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

func (n *node) fromOwner(r *http.Request) bool {
	return hmac.Equal([]byte(r.Header.Get("X-Key")), []byte(n.store.Local))
}

// serveLocal tells the owner's page about other computers and connects to them.
func (n *node) serveLocal(w http.ResponseWriter, r *http.Request) {
	if !n.fromOwner(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Method == "GET" {
		n.mu.Lock()
		list := []map[string]string{}
		for _, p := range n.found {
			list = append(list, map[string]string{"name": p.name, "addr": p.addr})
		}
		n.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(list)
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
