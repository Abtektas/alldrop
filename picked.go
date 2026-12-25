package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Files can be chosen outside the page: by a right click, or by dropping them on
// AllDrop's icon. The system then starts AllDrop with their paths. The page shows
// them, and the person only has to click a device. The page never sends paths, so
// that a page can read no other files than the ones chosen this way.

// Windows starts one AllDrop per selected file. Files that come this soon after
// each other belong together.
const pickedTogether = 3 * time.Second

type pickedFile struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Size int64  `json:"size"`
	path string
}

// pick makes files ready to send. It reports whether they need a new page.
func (n *node) pick(paths []string, to string) (fresh bool) {
	var files []pickedFile
	skipped := false
	for _, p := range paths {
		// Opening it now makes macOS ask for permission before the page appears.
		// Look first: opening a pipe would wait forever.
		info, err := os.Stat(p)
		if err != nil || !info.Mode().IsRegular() || !filepath.IsAbs(p) {
			skipped = true
			continue
		}
		f, err := os.Open(p)
		if err != nil {
			skipped = true
			continue
		}
		f.Close()
		files = append(files, pickedFile{newID(), cleanName(filepath.Base(p)), info.Size(), p})
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if fresh = time.Since(n.pickedAt) > pickedTogether; fresh {
		n.waiting, n.skipped = nil, false
	}
	n.pickedAt, n.sendTo = time.Now(), to
	n.skipped = n.skipped || skipped
	for _, f := range files {
		if len(n.waiting) == maxFiles {
			n.skipped = true
			break
		}
		n.waiting = append(n.waiting, f)
		n.picked[f.ID] = f
	}
	return fresh
}

type pickRequest struct {
	Time  string   `json:"time"`
	Paths []string `json:"paths"`
	To    string   `json:"to"`
	Proof string   `json:"proof"`
}

// provePick needs the secret, which only this user's programs can read. The
// owner's key is not enough to choose files: a page has it.
func (s *store) provePick(run string, req pickRequest) string {
	paths, _ := json.Marshal([]any{req.To, req.Paths})
	return prove([]byte(s.Secret), "pick", [32]byte{}, run+" "+req.Time+" "+string(paths))
}

// handOver gives files to the AllDrop that is running already. It reports
// whether they need a new page.
func handOver(port int, keys *store, run string, paths []string, to string) (fresh bool, err error) {
	req := pickRequest{Time: strconv.FormatInt(time.Now().UnixNano(), 16), Paths: paths, To: to}
	req.Proof = keys.provePick(run, req)
	body, _ := json.Marshal(req)
	c := http.Client{Timeout: 5 * time.Minute} // macOS may ask the person for permission
	r, err := c.Post(fmt.Sprintf("http://127.0.0.1:%d/local/pick", port), "application/json", bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK && r.StatusCode != http.StatusNoContent {
		return false, fmt.Errorf("the running AllDrop did not take the files (%s). If it is an older version, close it and try again", r.Status)
	}
	return r.StatusCode == http.StatusOK, nil
}

func (n *node) servePick(w http.ResponseWriter, r *http.Request) {
	var req pickRequest
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	ns, err := strconv.ParseInt(req.Time, 16, 64)
	age := time.Since(time.Unix(0, ns))
	if err != nil || age < 0 || age > time.Minute || !fromSameUser(r) || !sameProof(req.Proof, n.store.provePick(n.id, req)) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if !n.pick(req.Paths, req.To) {
		w.WriteHeader(http.StatusNoContent)
	}
}

// serveTaken removes files from the page: they were offered, or not wanted.
func (n *node) serveTaken(w http.ResponseWriter) {
	n.mu.Lock()
	n.waiting, n.skipped, n.sendTo = nil, false, ""
	n.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

// countingFile knows how much of it has been read, and stops with its page.
type countingFile struct {
	io.Reader
	ctx  context.Context
	read atomic.Int64
}

func (f *countingFile) Read(b []byte) (int, error) {
	if err := f.ctx.Err(); err != nil {
		return 0, err
	}
	c, err := f.Reader.Read(b)
	f.read.Add(int64(c))
	return c, err
}

// status is a response of which only the status matters.
type status struct {
	header http.Header
	code   int
}

func (s *status) Header() http.Header         { return s.header }
func (s *status) Write(b []byte) (int, error) { return len(b), nil }
func (s *status) WriteHeader(code int)        { s.code = code }

// servePutPicked uploads a chosen file from the disk, for the page. It answers
// with the number of bytes sent so far, one per line, and "ok" at the end.
func (n *node) servePutPicked(w http.ResponseWriter, r *http.Request) {
	n.mu.Lock()
	f, known := n.picked[r.URL.Query().Get("file")]
	h, m := n.hub, n.member
	n.mu.Unlock()
	pull := r.URL.Query().Get("pull")
	if !known || len(pull) != 32 || strings.Trim(pull, "0123456789abcdef") != "" {
		http.Error(w, "unknown file", http.StatusNotFound)
		return
	}
	disk, err := os.Open(f.path)
	if err != nil {
		http.Error(w, "cannot read the file", http.StatusNotFound)
		return
	}
	defer disk.Close()
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	body := &countingFile{Reader: io.LimitReader(disk, f.Size), ctx: ctx}
	base := "http://localhost"
	if m != nil {
		base = "https://" + m.addr
	}
	put, err := http.NewRequestWithContext(ctx, "POST", base+"/put/"+pull, body)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	put.ContentLength = f.Size
	if f.Size == 0 {
		put.Body = http.NoBody
	}
	put.Header.Set("X-Token", r.Header.Get("X-Token"))
	done := make(chan bool, 1)
	go func() {
		if m == nil {
			s := &status{http.Header{}, http.StatusOK}
			h.ServeHTTP(s, put)
			done <- s.code == http.StatusNoContent
			return
		}
		res, err := m.client.Do(put)
		if err == nil {
			res.Body.Close()
		}
		done <- err == nil && res.StatusCode == http.StatusNoContent
	}()

	rc := http.NewResponseController(w)
	tick := time.NewTicker(300 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case ok := <-done:
			if ok {
				io.WriteString(w, "ok\n")
			}
			return
		case <-tick.C:
			fmt.Fprintln(w, body.read.Load())
			if rc.Flush() != nil {
				cancel()
			}
		}
	}
}
