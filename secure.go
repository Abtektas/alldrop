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
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// The join code uses letters and digits that are hard to confuse.
const (
	codeLetters  = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
	codeLength   = 6
	wrongPerMin  = 10 // wrong codes allowed per address and minute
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

// guard checks join codes and slows down guessing.
type guard struct {
	code  string
	mu    sync.Mutex
	since time.Time
	wrong map[string]int
}

// check returns the HTTP status for a join attempt.
func (g *guard) check(code, remote string) int {
	ip, _, _ := net.SplitHostPort(remote)
	g.mu.Lock()
	defer g.mu.Unlock()
	if time.Since(g.since) > time.Minute {
		g.since, g.wrong = time.Now(), map[string]int{}
	}
	if g.wrong[ip] >= wrongPerMin {
		return http.StatusTooManyRequests
	}
	code = strings.ToUpper(strings.TrimSpace(code))
	if subtle.ConstantTimeCompare([]byte(code), []byte(g.code)) != 1 {
		g.wrong[ip]++
		return http.StatusUnauthorized
	}
	return http.StatusOK
}

// loadCert returns this computer's certificate. It is kept between runs, so a
// browser that has accepted it warns again only if it really changes.
func loadCert() (tls.Certificate, error) {
	path := ""
	if dir, err := os.UserConfigDir(); err == nil {
		path = filepath.Join(dir, "alldrop", "identity.pem")
		if data, err := os.ReadFile(path); err == nil {
			if c, err := tls.X509KeyPair(data, data); err == nil {
				leaf, err := x509.ParseCertificate(c.Certificate[0])
				if err == nil && time.Now().Before(leaf.NotAfter) {
					return c, nil
				}
			}
		}
	}
	data, err := createCert()
	if err != nil {
		return tls.Certificate{}, err
	}
	if path != "" && os.MkdirAll(filepath.Dir(path), 0o700) == nil {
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

// localOrRedirect serves this computer itself, whose traffic never leaves it,
// and sends everyone else to HTTPS.
func localOrRedirect(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		if net.ParseIP(ip).IsLoopback() {
			h.ServeHTTP(w, r)
			return
		}
		if !hostAllowed(r.Host) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		http.Redirect(w, r, "https://"+r.Host+"/", http.StatusTemporaryRedirect)
	})
}

// serve runs the hub until it fails. A nil certificate means plain HTTP.
func serve(ln net.Listener, h http.Handler, cert *tls.Certificate) error {
	server := func(h http.Handler) *http.Server {
		return &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10}
	}
	if cert == nil {
		return server(h).Serve(ln)
	}
	secure, plain := split(ln)
	go server(localOrRedirect(h)).Serve(plain)
	s := server(h)
	// Every browser's certificate warning would be logged as a handshake error.
	s.ErrorLog = log.New(io.Discard, "", 0)
	s.TLSConfig = &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS12}
	// HTTP/1.1 only: simpler, and no slower for a few large streams.
	s.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
	return s.ServeTLS(secure, "", "")
}
