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
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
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
	certValidity = 365 * 24 * time.Hour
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
// the code for phones and guests, works once, and is replaced regularly. That
// leaves no time to find it out from a proof that a fake host has captured.
type pairing struct {
	guard guard
	print [32]byte

	mu        sync.Mutex
	born      time.Time
	now, last *strongCode
}

type strongCode struct {
	text string
	key  func() []byte
}

func (p *pairing) fresh() *strongCode {
	text := newCode()
	return &strongCode{text, sync.OnceValue(func() []byte { return strengthen(text, p.print) })}
}

// codes returns the current code and, if it is not too old, the one before.
func (p *pairing) codes() []*strongCode {
	p.mu.Lock()
	defer p.mu.Unlock()
	if age := time.Since(p.born); age > pairPeriod {
		if age > 2*pairPeriod {
			p.now = nil
		}
		p.last, p.now, p.born = p.now, p.fresh(), time.Now()
	}
	if p.last == nil {
		return []*strongCode{p.now}
	}
	return []*strongCode{p.now, p.last}
}

// used replaces the codes after one of them has worked. It reports false if
// that has already happened.
func (p *pairing) used(c *strongCode) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if c != p.now && c != p.last {
		return false
	}
	p.last, p.now, p.born = nil, p.fresh(), time.Now()
	return true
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
	r *bufio.Reader
}

func (c peekedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

func split(ln net.Listener) (secure, plain *splitListener) {
	done := make(chan struct{})
	secure = &splitListener{Listener: ln, conns: make(chan net.Conn), done: done}
	plain = &splitListener{Listener: ln, conns: make(chan net.Conn), done: done}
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
			go func() {
				p := peekedConn{c, bufio.NewReader(c)}
				c.SetReadDeadline(time.Now().Add(10 * time.Second))
				first, err := p.r.Peek(1)
				if err != nil {
					c.Close()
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
					c.Close()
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
