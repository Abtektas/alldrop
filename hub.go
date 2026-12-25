package main

import (
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

//go:embed index.html
var page []byte

const (
	maxFiles    = 1000             // per transfer
	maxOffers   = 20               // open transfers per sender
	maxDevices  = 100              // guests; as many places are kept for your own computers
	maxOffer    = 1 << 20          // bytes in the list of files
	maxBody     = 16 << 10         // bytes in any other request, except files
	maxHeld     = 4 << 20          // bytes of open offers from one address
	maxHeldAll  = 32 << 20         // the same for all guests together
	maxQueue    = 2 << 20          // bytes of events waiting for one device
	maxName     = 100              // characters in a file name
	senderWait  = 30 * time.Second // how long a download waits for the sender
	forgetAfter = 2 * time.Minute  // how long a device may be offline
)

// device is one open browser page. The token is its secret; the ID is public.
type device struct {
	id, name, token string
	chosen          string      // the name before nameFor made it clear
	addr            string      // where it joined from; see guesser
	guest           bool        // joined with the guest code
	remote          bool        // not on the host computer itself
	computer        string      // the lasting ID of the owner's computer; see store.computer
	events          chan []byte // nil while offline
	queued          int         // bytes in events
	offline         *time.Timer
}

type file struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
}

type transfer struct {
	id       string
	from, to *device
	files    []file
	held     int // bytes, about
}

// pull joins one download (receiver) to one upload (sender).
// Bytes go straight through; nothing is written to the host's disk.
type pull struct {
	from *device
	size int64
	body chan io.Reader
	done chan error
	gone chan struct{} // closed when the download ends
}

type hub struct {
	mux       *http.ServeMux
	code      string // for phones and guests; guarded by mu
	memberKey string // for the owners of member computers
	guard     guard
	link      func() string
	mu        sync.Mutex
	devices   map[string]*device // by token
	transfers map[string]*transfer
	pulls     map[string]*pull
}

func newHub(link func() string, code string) *hub {
	h := &hub{mux: http.NewServeMux(), link: link, code: code, memberKey: newID(), devices: map[string]*device{},
		transfers: map[string]*transfer{}, pulls: map[string]*pull{}}
	h.mux.HandleFunc("GET /{$}", servePage)
	h.mux.HandleFunc("GET /qr.svg", func(w http.ResponseWriter, r *http.Request) {
		// Not by code: a website could show this image to use up all attempts.
		if !h.knows(r.URL.Query().Get("token")) {
			http.Error(w, "join first", http.StatusForbidden)
			return
		}
		q, err := encodeQR(joinLink(h.link(), h.guestCode()))
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "image/svg+xml")
		io.WriteString(w, q.svg())
	})
	h.mux.HandleFunc("POST /join", h.serveJoin)
	h.mux.HandleFunc("GET /events", h.serveEvents)
	h.mux.HandleFunc("POST /offer", h.serveOffer)
	h.mux.HandleFunc("POST /decline", h.serveDecline)
	h.mux.HandleFunc("GET /get/{transfer}/{file}", h.serveGet)
	h.mux.HandleFunc("POST /put/{pull}", h.servePut)
	return h
}

func (h *hub) ServeHTTP(w http.ResponseWriter, r *http.Request) { h.mux.ServeHTTP(w, r) }

func servePage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(page)
}

// knows reports whether a device with this token has joined.
func (h *hub) knows(token string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.devices[token] != nil
}

// busy reports whether another device is online here.
func (h *hub) busy() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, d := range h.devices {
		if d.remote && d.events != nil {
			return true
		}
	}
	return false
}

// people lists the owners' computers that are online here.
func (h *hub) people() []person {
	h.mu.Lock()
	defer h.mu.Unlock()
	var list []person
	for _, d := range h.devices {
		if d.computer != "" && d.events != nil {
			list = append(list, person{ID: d.computer, Name: d.chosen})
		}
	}
	return list
}

// sending reports whether a file is on its way.
func (h *hub) sending() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.pulls) > 0
}

func (h *hub) guestCode() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.code
}

// sendHello tells a page how phones and guests join. The caller holds h.mu.
func (h *hub) sendHello(d *device) {
	h.send(d, "hello", map[string]string{"link": h.link(), "code": h.code})
}

// renewGuests makes a new code and removes everyone who joined with the old
// one. Without encryption, others may have seen the code and the tokens.
func (h *hub) renewGuests() {
	h.mu.Lock()
	h.code = newCode()
	var guests []*device
	for _, d := range h.devices {
		if !d.guest {
			h.sendHello(d)
			continue
		}
		if d.events != nil {
			close(d.events)
			d.events = nil
		}
		if d.offline != nil {
			d.offline.Stop()
		}
		guests = append(guests, d)
	}
	h.mu.Unlock()
	for _, d := range guests {
		h.forget(d)
	}
	h.mu.Lock()
	h.sendDevices()
	h.mu.Unlock()
}

// close ends all pages' connections; they reconnect to the new host.
func (h *hub) close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for token, d := range h.devices {
		if d.events != nil {
			close(d.events)
			d.events = nil
		}
		if d.offline != nil {
			d.offline.Stop()
		}
		delete(h.devices, token)
	}
}

func hostAllowed(host string) bool {
	if s, _, err := net.SplitHostPort(host); err == nil {
		host = s
	}
	return host == "localhost" || net.ParseIP(strings.Trim(host, "[]")) != nil
}

func newID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// send queues an event for a device. The caller holds h.mu.
func (h *hub) send(d *device, event string, data any) bool {
	if d.events == nil {
		return false
	}
	j, _ := json.Marshal(data)
	msg := []byte("event: " + event + "\ndata: " + string(j) + "\n\n")
	if d.queued+len(msg) > maxQueue {
		return false
	}
	select {
	case d.events <- msg:
		d.queued += len(msg)
		return true
	default:
		return false
	}
}

// sendDevices tells every page who is online. The caller holds h.mu.
func (h *hub) sendDevices() {
	type entry struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		Computer string `json:"computer,omitempty"`
	}
	for _, to := range h.devices {
		list := []entry{}
		for _, d := range h.devices {
			if d != to && d.events != nil {
				list = append(list, entry{d.id, d.name, d.computer})
			}
		}
		sort.Slice(list, func(a, b int) bool { return list[a].Name+list[a].ID < list[b].Name+list[b].ID })
		h.send(to, "devices", list)
	}
}

// serveJoin exchanges the join code for a token, the device's secret.
func (h *hub) serveJoin(w http.ResponseWriter, r *http.Request) {
	code, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64))
	if err != nil {
		http.Error(w, "bad code", http.StatusBadRequest)
		return
	}
	// The member key is too long to guess, so wrong guesses by others at the
	// same address do not count against it.
	if subtle.ConstantTimeCompare(code, []byte(h.memberKey)) == 1 {
		h.admit(w, r, false)
		return
	}
	if status := h.guard.check(string(code), h.guestCode(), r.RemoteAddr); status != http.StatusOK {
		http.Error(w, "join refused", status)
		return
	}
	h.admit(w, r, true)
}

func (h *hub) admit(w http.ResponseWriter, r *http.Request, guest bool) {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	h.mu.Lock()
	defer h.mu.Unlock()
	guests := 0
	for _, d := range h.devices {
		if d.guest {
			guests++
		}
	}
	if guest && guests >= maxDevices || len(h.devices) >= 2*maxDevices {
		http.Error(w, "too many devices", http.StatusServiceUnavailable)
		return
	}
	d := &device{id: newID(), token: newID(), guest: guest, addr: guesser(r.RemoteAddr), remote: !net.ParseIP(ip).IsLoopback()}
	d.offline = time.AfterFunc(forgetAfter, func() { h.forget(d) })
	h.devices[d.token] = d
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"token": d.token, "code": h.code})
}

// nameFor makes sure that a device cannot pass for another one: guests are
// always marked, and no two devices have the same name. The caller holds h.mu.
func (h *hub) nameFor(d *device, chosen string) string {
	for i := 1; ; i++ {
		name := chosen
		switch {
		case d.guest && i == 1:
			name += " (guest)"
		case d.guest:
			name += fmt.Sprintf(" (guest %d)", i)
		case i > 1:
			name += fmt.Sprintf(" (%d)", i)
		}
		taken := false
		for _, o := range h.devices {
			// A computer's closed page does not keep its name from the next one.
			closed := !d.guest && !o.guest && o.addr == d.addr && o.events == nil
			taken = taken || o != d && !closed && strings.EqualFold(o.name, name)
		}
		if !taken {
			return name
		}
	}
}

func (h *hub) serveEvents(w http.ResponseWriter, r *http.Request) {
	chosen := shortName(r.URL.Query().Get("name"))
	events := make(chan []byte, 256)

	h.mu.Lock()
	d := h.devices[r.URL.Query().Get("token")]
	if d == nil {
		h.mu.Unlock()
		http.Error(w, "unknown device", http.StatusForbidden)
		return
	}
	if d.offline != nil {
		d.offline.Stop()
	}
	if d.events != nil {
		close(d.events) // the page reconnected before the old connection ended
	}
	if d.chosen != chosen { // a reconnecting page keeps its name
		d.chosen, d.name = chosen, h.nameFor(d, chosen)
	}
	if c := r.URL.Query().Get("computer"); !d.guest && len(c) == 32 {
		d.computer = c
	}
	d.events, d.queued = events, 0
	h.sendHello(d)
	h.sendDevices()
	// Repeat open offers: one may have been lost with the old connection.
	for _, t := range h.transfers {
		if t.to == d {
			h.sendOffer(t)
		}
	}
	h.mu.Unlock()

	defer func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if d.events != events {
			return
		}
		d.events = nil
		d.offline = time.AfterFunc(forgetAfter, func() { h.forget(d) })
		h.sendDevices()
	}()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	rc := http.NewResponseController(w)
	beat := time.NewTicker(10 * time.Second)
	defer beat.Stop()
	for {
		msg := []byte(": keep-alive\n\n")
		select {
		case m, ok := <-events:
			if !ok {
				return
			}
			h.mu.Lock()
			if d.events == events {
				d.queued -= len(m)
			}
			h.mu.Unlock()
			msg = m
		case <-beat.C:
		case <-r.Context().Done():
			return
		}
		rc.SetWriteDeadline(time.Now().Add(20 * time.Second))
		if _, err := w.Write(msg); err != nil || rc.Flush() != nil {
			return
		}
	}
}

func (h *hub) forget(d *device) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if d.events != nil {
		return
	}
	delete(h.devices, d.token)
	for _, t := range h.transfers {
		if t.from == d || t.to == d {
			h.end(t, "left")
		}
	}
}

// end removes a transfer and tells both sides why: "declined" (by the
// receiver), "cancelled" (by the sender) or "left" (one side is gone). Pages
// of older versions only know "gone". The caller holds h.mu.
func (h *hub) end(t *transfer, why string) {
	delete(h.transfers, t.id)
	for _, d := range []*device{t.from, t.to} {
		h.send(d, "ended", map[string]string{"id": t.id, "why": why})
		h.send(d, "gone", t.id)
	}
}

func (h *hub) sendOffer(t *transfer) bool {
	return h.send(t.to, "offer", map[string]any{"id": t.id, "from": t.from.name, "files": t.files})
}

func (h *hub) serveOffer(w http.ResponseWriter, r *http.Request) {
	var req struct {
		To    string `json:"to"`
		Files []file `json:"files"`
	}
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxOffer)).Decode(&req)
	if err != nil || len(req.Files) == 0 || len(req.Files) > maxFiles {
		http.Error(w, "bad offer", http.StatusBadRequest)
		return
	}
	held := 0
	for i := range req.Files {
		f := &req.Files[i]
		f.Name = strings.Clone(cleanName(f.Name)) // do not keep a long original
		held += len(f.Name) + 64
		if f.Size < 0 {
			http.Error(w, "bad size", http.StatusBadRequest)
			return
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	from := h.devices[r.Header.Get("X-Token")]
	if from == nil {
		http.Error(w, "unknown device", http.StatusForbidden)
		return
	}
	open, fromAddr, fromGuests := 0, held, held
	for _, t := range h.transfers {
		if t.from == from {
			open++
		}
		if t.from.addr == from.addr { // one guest can join many times
			fromAddr += t.held
		}
		if t.from.guest {
			fromGuests += t.held
		}
	}
	if open >= maxOffers || fromAddr > maxHeld || from.guest && fromGuests > maxHeldAll {
		http.Error(w, "too many open transfers", http.StatusTooManyRequests)
		return
	}
	for _, d := range h.devices {
		if d.id != req.To || d == from {
			continue
		}
		t := &transfer{newID(), from, d, req.Files, held}
		if !h.sendOffer(t) {
			break
		}
		h.transfers[t.id] = t
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"id": t.id})
		return
	}
	http.Error(w, "device is offline", http.StatusNotFound)
}

// serveDecline ends a transfer for both sides. Either side may call it.
func (h *hub) serveDecline(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	h.mu.Lock()
	defer h.mu.Unlock()
	d, t := h.devices[r.Header.Get("X-Token")], h.transfers[id]
	if d == nil || t == nil || t.from != d && t.to != d {
		http.Error(w, "unknown transfer", http.StatusNotFound)
		return
	}
	if t.to == d {
		h.end(t, "declined")
	} else {
		h.end(t, "cancelled")
	}
	w.WriteHeader(http.StatusNoContent)
}

// serveGet streams one file to the receiver. The page navigates here, so
// failures answer "no content", which keeps the page open; it learns the
// result from the "saved" event.
func (h *hub) serveGet(w http.ResponseWriter, r *http.Request) {
	index, err := strconv.Atoi(r.PathValue("file"))
	pullID := newID()
	h.mu.Lock()
	t := h.transfers[r.PathValue("transfer")]
	if err != nil || t == nil || index < 0 || index >= len(t.files) {
		h.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	f := t.files[index]
	p := &pull{t.from, f.Size, make(chan io.Reader), make(chan error, 1), make(chan struct{})}
	h.pulls[pullID] = p
	online := h.send(t.from, "pull", map[string]any{"pull": pullID, "id": t.id, "file": index})
	h.mu.Unlock()

	ok := false
	defer func() {
		h.mu.Lock()
		delete(h.pulls, pullID)
		h.send(t.to, "saved", map[string]any{"id": t.id, "file": index, "ok": ok})
		h.mu.Unlock()
		close(p.gone)
	}()
	if !online {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	var body io.Reader
	select {
	case body = <-p.body:
	case <-time.After(senderWait):
		w.WriteHeader(http.StatusNoContent)
		return
	case <-r.Context().Done():
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(f.Size, 10))
	w.Header().Set("Content-Disposition", disposition(f.Name))
	w.Header().Set("Cache-Control", "no-store")
	_, err = io.CopyN(w, body, f.Size)
	p.done <- err
	if err != nil {
		// Cut the connection so the browser reports a failed download
		// instead of keeping half a file.
		panic(http.ErrAbortHandler)
	}
	ok = true
}

func (h *hub) servePut(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	p := h.pulls[r.PathValue("pull")]
	if p == nil || p.from.token != r.Header.Get("X-Token") || r.ContentLength != p.size {
		h.mu.Unlock()
		http.Error(w, "unknown upload", http.StatusNotFound)
		return
	}
	h.mu.Unlock()
	http.NewResponseController(w).SetReadDeadline(time.Time{}) // a file may take long
	select {
	case p.body <- r.Body:
	case <-p.gone:
		http.Error(w, "the receiver left", http.StatusGone)
		return
	}
	// r.Body is only valid until this handler returns, so wait for the copy.
	if err := <-p.done; err != nil {
		http.Error(w, "transfer interrupted", http.StatusBadGateway)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// cleanName removes folders and characters that are unsafe in file names.
func cleanName(s string) string {
	s = s[strings.LastIndexAny(s, `/\`)+1:]
	s = strings.Map(func(c rune) rune {
		if strings.ContainsRune(`<>:"|?*`, c) {
			return '_'
		}
		return c
	}, printable(s))
	if s = strings.TrimSpace(s); strings.Trim(s, ".") == "" {
		return "file"
	}
	if c := []rune(s); len(c) > maxName { // keep the end, which has the file type
		s = string(c[:maxName-20]) + "_" + string(c[len(c)-19:])
	}
	return s
}

func shortName(s string) string {
	s = strings.TrimSpace(printable(s))
	if c := []rune(s); len(c) > 40 {
		s = string(c[:40])
	}
	if s == "" {
		return "Device"
	}
	return s
}

// printable drops control and invisible characters. Some of those can reverse
// text, which would let "photo_gpj.exe" be shown as "photo_exe.jpg".
func printable(s string) string {
	return strings.Map(func(c rune) rune {
		if unicode.Is(unicode.C, c) {
			return -1
		}
		return c
	}, strings.ToValidUTF8(s, "_"))
}

func disposition(name string) string {
	if v := mime.FormatMediaType("attachment", map[string]string{"filename": name}); v != "" {
		return v
	}
	return "attachment; filename*=utf-8''" + url.PathEscape(name)
}
