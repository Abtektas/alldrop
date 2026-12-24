package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The join code uses letters and digits that are hard to confuse.
const (
	codeLetters  = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
	codeLength   = 6
	wrongPerMin  = 10  // wrong codes allowed per address and minute
	wrongTotal   = 300 // the same for all addresses together
	pairPeriod   = 10 * time.Minute
	exchangeTime = 30 * time.Second // between the two requests of a pairing
	certValidity = 365 * 24 * time.Hour
	maxConns     = 512 // open connections from other devices
	maxConnsAddr = 64  // the same from one address
)

func newCode() string {
	b := make([]byte, codeLength)
	for i := range b {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(codeLetters))))
		if err != nil {
			panic(err)
		}
		b[i] = codeLetters[n.Int64()]
	}
	return string(b)
}

// guard slows down guessing. It counts an attempt before the answer is known,
// so that many attempts at the same moment do not slip through.
type guard struct {
	mu    sync.Mutex
	since time.Time
	total int
	tries map[string]int
}

// attempt reports whether this address may try a code now.
func (g *guard) attempt(remote string) bool {
	who := guesser(remote)
	g.mu.Lock()
	defer g.mu.Unlock()
	if time.Since(g.since) > time.Minute {
		g.since, g.total, g.tries = time.Now(), 0, map[string]int{}
	}
	if g.tries[who] >= wrongPerMin || g.total >= wrongTotal {
		return false
	}
	g.tries[who]++
	g.total++
	return true
}

// right takes back an attempt that had the right code.
func (g *guard) right(remote string) {
	who := guesser(remote)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.tries[who] > 0 {
		g.tries[who]--
		g.total--
	}
}

// guesser groups IPv6 addresses by network, because one device can have
// any number of them.
func guesser(remote string) string {
	a, err := netip.ParseAddrPort(remote)
	if err != nil {
		return remote
	}
	ip := a.Addr().Unmap().WithZone("")
	if ip.Is6() {
		p, _ := ip.Prefix(64)
		return p.String()
	}
	return ip.String()
}

// check returns the HTTP status for an attempt to enter code where want is right.
func (g *guard) check(code, want, remote string) int {
	if !g.attempt(remote) {
		return http.StatusTooManyRequests
	}
	if subtle.ConstantTimeCompare([]byte(tidyCode(code)), []byte(want)) != 1 {
		return http.StatusUnauthorized
	}
	g.right(remote)
	return http.StatusOK
}

func tidyCode(s string) string { return strings.ToUpper(strings.TrimSpace(s)) }

// pairing holds the code that adds a computer for good. It is separate from
// the code for phones and guests, works once, and is replaced regularly.
type pairing struct {
	guard guard
	print [32]byte

	mu        sync.Mutex
	born      time.Time
	now, last string
	open      map[string]exchange // by nonce; waiting for the member's proof
}

type exchange struct {
	born   time.Time
	proofs map[string]string // what the member must send, and the code it proves
}

// codes returns the current code and, if it is not too old, the one before.
func (p *pairing) codes() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if age := time.Since(p.born); age > pairPeriod {
		if age > 2*pairPeriod {
			p.now = ""
		}
		p.last, p.now, p.born = p.now, newCode(), time.Now()
	}
	if p.last == "" {
		return []string{p.now}
	}
	return []string{p.now, p.last}
}

// used replaces the codes after one of them has worked. It reports false if
// that has already happened.
func (p *pairing) used(code string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if code != p.now && code != p.last {
		return false
	}
	p.last, p.now, p.born = "", newCode(), time.Now()
	return true
}

// offer answers a member's share. The caller has counted this as an attempt,
// which also limits how many exchanges can be open.
func (p *pairing) offer(nonce string, share []byte) ([]pairOffer, error) {
	var offers []pairOffer
	e := exchange{time.Now(), map[string]string{}}
	for _, code := range p.codes() {
		side, err := newCPace(code, pairContext(p.print), []byte(nonce))
		if err != nil {
			return nil, err
		}
		k, err := side.pairKey(share, nonce, share, side.share)
		if err != nil {
			return nil, err
		}
		offers = append(offers, pairOffer{side.share, prove(k, "host", p.print, nonce)})
		e.proofs[prove(k, "member", p.print, nonce)] = code
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for n, old := range p.open {
		if time.Since(old.born) > exchangeTime {
			delete(p.open, n)
		}
	}
	if _, taken := p.open[nonce]; taken {
		return nil, errors.New("nonce used twice")
	}
	if p.open == nil {
		p.open = map[string]exchange{}
	}
	p.open[nonce] = e
	return offers, nil
}

// finish returns the code that the proof belongs to, or "". An exchange allows
// one proof.
func (p *pairing) finish(nonce, proof string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.open[nonce]
	delete(p.open, nonce)
	if time.Since(e.born) > exchangeTime {
		return ""
	}
	for want, code := range e.proofs {
		if sameProof(proof, want) {
			return code
		}
	}
	return ""
}

// fromSameUser reports whether a request from this computer comes from the user
// who runs AllDrop. On Linux, all users can read the command line that starts
// the browser, and so the ticket in it. The system's list of connections tells
// who is really asking. Root is accepted: it can read everything anyway.
func fromSameUser(r *http.Request) bool {
	if runtime.GOOS != "linux" {
		return true
	}
	local, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !ok {
		return false
	}
	readable := false
	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		table, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		readable = true
		if uid, ok := connectionUser(string(table), r.RemoteAddr, local.String()); ok {
			return uid == os.Getuid() || uid == 0
		}
	}
	// Where the system hides this list, it hides other users' programs too.
	return !readable
}

// connectionUser finds who opened the connection between two addresses.
func connectionUser(table, from, to string) (uid int, ok bool) {
	a, errA := netip.ParseAddrPort(from)
	b, errB := netip.ParseAddrPort(to)
	if errA != nil || errB != nil {
		return 0, false
	}
	for line := range strings.Lines(table) {
		f := strings.Fields(line)
		// 01 is an open connection. The list shows closed ones as root's.
		if len(f) < 8 || f[3] != "01" || !sameAddr(f[1], a) || !sameAddr(f[2], b) {
			continue
		}
		uid, err := strconv.Atoi(f[7])
		return uid, err == nil
	}
	return 0, false
}

// sameAddr compares with an address such as "0100007F:0E99" (127.0.0.1:3737).
// Each group of four bytes is reversed.
func sameAddr(s string, want netip.AddrPort) bool {
	ip, port, _ := strings.Cut(s, ":")
	b, err := hex.DecodeString(ip)
	p, errP := strconv.ParseUint(port, 16, 16)
	if err != nil || errP != nil || len(b)%4 != 0 {
		return false
	}
	for i := 0; i < len(b); i += 4 {
		slices.Reverse(b[i : i+4])
	}
	got, ok := netip.AddrFromSlice(b)
	return ok && got.Unmap() == want.Addr().Unmap().WithZone("") && uint16(p) == want.Port()
}

// nearby reports whether an address is on a local network. AllDrop does not
// answer the internet, even on a computer that is reachable from there.
func nearby(a net.Addr) bool {
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return false
	}
	ip := ap.Addr().Unmap().WithZone("")
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return true
	}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.Contains(ip.AsSlice()) {
			return true
		}
	}
	return false
}

// loadCert returns this computer's certificate. It is kept between runs, so a
// browser that has accepted it warns again only if it really changes.
func loadCert() (tls.Certificate, error) {
	path := configPath("identity.pem")
	if data, err := os.ReadFile(path); err == nil {
		if c, err := tls.X509KeyPair(data, data); err == nil {
			leaf, err := x509.ParseCertificate(c.Certificate[0])
			if err == nil && time.Now().Before(leaf.NotAfter) {
				return c, nil
			}
		}
	}
	data, err := createCert()
	if err != nil {
		return tls.Certificate{}, err
	}
	if path != "" {
		// Failing to save is harmless: the next run makes a new certificate.
		os.Remove(path)
		os.WriteFile(path, data, 0o600)
	}
	return tls.X509KeyPair(data, data)
}

func createCert() ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	t := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "AllDrop"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-24 * time.Hour), // allow for wrong clocks
		NotAfter:     time.Now().Add(certValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, i := range interfaces() {
		t.IPAddresses = append(t.IPAddresses, i.ip)
	}
	cert, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})...), nil
}

// fingerprint is written the way browsers show it in their certificate details.
func fingerprint(c tls.Certificate) string {
	return strings.ReplaceAll(fmt.Sprintf("% X", sha256.Sum256(c.Certificate[0])), " ", ":")
}

// splitListener accepts HTTPS and plain HTTP on one port, so that a link typed
// without "https://" still works. Plain connections go to the second listener.
type splitListener struct {
	net.Listener
	conns chan net.Conn
	done  chan struct{}
	err   error
}

type peekedConn struct {
	net.Conn
	r     *bufio.Reader
	freed func()
}

func (c peekedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

func (c peekedConn) Close() error {
	c.freed()
	return c.Conn.Close()
}

// connLimit counts open connections, so that nobody on the network can use up
// this computer's memory with them. This computer itself is not limited.
type connLimit struct {
	mu    sync.Mutex
	total int
	from  map[string]int
}

// take counts a connection. If there is room, it returns what to call when the
// connection closes; calling that more than once is harmless.
func (l *connLimit) take(remote string) (free func(), ok bool) {
	if a, err := netip.ParseAddrPort(remote); err == nil && a.Addr().Unmap().IsLoopback() {
		return func() {}, true
	}
	who := guesser(remote)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= maxConns || l.from[who] >= maxConnsAddr {
		return nil, false
	}
	if l.from == nil {
		l.from = map[string]int{}
	}
	l.total++
	l.from[who]++
	return sync.OnceFunc(func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.total--
		if l.from[who]--; l.from[who] == 0 {
			delete(l.from, who)
		}
	}), true
}

func split(ln net.Listener) (secure, plain *splitListener) {
	done := make(chan struct{})
	secure = &splitListener{Listener: ln, conns: make(chan net.Conn), done: done}
	plain = &splitListener{Listener: ln, conns: make(chan net.Conn), done: done}
	var limit connLimit
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			if err != nil {
				secure.err, plain.err = err, err
				return
			}
			if !nearby(c.RemoteAddr()) {
				c.Close()
				continue
			}
			free, ok := limit.take(c.RemoteAddr().String())
			if !ok {
				c.Close()
				continue
			}
			go func() {
				p := peekedConn{c, bufio.NewReader(c), free}
				c.SetReadDeadline(time.Now().Add(10 * time.Second))
				first, err := p.r.Peek(1)
				if err != nil {
					p.Close()
					return
				}
				c.SetReadDeadline(time.Time{})
				to := plain
				if first[0] == 0x16 { // a TLS handshake starts with this byte
					to = secure
				}
				select {
				case to.conns <- p:
				case <-done:
					p.Close()
				}
			}()
		}
	}()
	return secure, plain
}

func (l *splitListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, l.err
	}
}

// serve runs until it fails.
func serve(ln net.Listener, h http.Handler, cert tls.Certificate) error {
	server := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		// HTTP/1.1 only: simpler, and no slower for a few large streams.
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
		// Every browser's certificate warning would be logged as an error.
		ErrorLog: log.New(io.Discard, "", 0),
	}
	secure, plain := split(ln)
	go server.Serve(plain)
	return server.ServeTLS(secure, "", "")
}
