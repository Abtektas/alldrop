package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// On the owner's own page, AllDrop itself saves received files, always in the
// same folder. Phones and guests use their browser's downloads.
//
// The page never sends a path: the owner takes one of the usual folders, or
// chooses another in the system's own window. Each system's file has:
//
//	systemFolder(place) string      "documents" or "desktop"; "" if unknown
//	chooseFolder(title, start)      "" if the person cancels
//	openFolder(path) error
//	markDownloaded(path)            so that the system warns before it runs a program
//	showNote(text) error            a notification of the system

// saveFolder returns where files go: which place, and its path or "".
func (s *store) saveFolder() (place, path string) {
	s.mu.Lock()
	place = s.Folder
	s.mu.Unlock()
	switch place {
	case "":
		place = "documents"
	case "desktop":
	default:
		return "other", place
	}
	if path = systemFolder(place); path == "" {
		return place, ""
	}
	return place, filepath.Join(path, "AllDrop")
}

func (s *store) setFolder(folder string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Folder = folder
	s.save()
}

// readyFolder makes AllDrop's own folder if necessary, but not one that the
// owner chose: it may be on a disk that is not connected now.
func (s *store) readyFolder() (string, error) {
	place, path := s.saveFolder()
	if path == "" {
		return "", errors.New("the folder is unknown")
	}
	if place != "other" {
		return path, os.MkdirAll(path, 0o755)
	}
	return path, nil
}

func newPart(dir string) (*os.File, error) {
	return os.OpenFile(filepath.Join(dir, "AllDrop-"+newID()+".part"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o666)
}

func (n *node) serveFolder(w http.ResponseWriter, r *http.Request) {
	var req struct{ Place, Title string }
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	switch req.Place {
	case "documents":
		n.store.setFolder("")
	case "desktop":
		n.store.setFolder("desktop")
	case "other":
		if !n.choosing.TryLock() { // its window is open already
			w.WriteHeader(http.StatusNoContent)
			return
		}
		defer n.choosing.Unlock()
		_, start := n.store.saveFolder()
		if !exists(start) {
			start = ""
		}
		path, err := chooseFolder(req.Title, start)
		if err == nil && path != "" {
			var f *os.File
			if f, err = newPart(path); err == nil { // files can be saved there
				f.Close()
				os.Remove(f.Name())
				n.store.setFolder(path)
			}
		}
		answer(w, err)
		return
	default:
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (n *node) serveOpenFolder(w http.ResponseWriter) {
	dir, err := n.store.readyFolder()
	if err == nil {
		var info os.FileInfo
		if info, err = os.Stat(dir); err == nil && !info.IsDir() {
			err = errors.New("this is not a folder")
		}
	}
	if err == nil {
		err = openFolder(dir)
	}
	answer(w, err)
}

// received takes a file from the hub on this computer, like a browser.
type received struct {
	status
	to io.Writer
}

func (d *received) Write(b []byte) (int, error) { return d.to.Write(b) }

// countingWriter knows how much was written. It takes no more than the size that
// the person has seen, and stops with its page.
type countingWriter struct {
	io.Writer
	ctx   context.Context
	limit int64
	count atomic.Int64
}

func (c *countingWriter) Write(b []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	if int64(len(b)) > c.limit-c.count.Load() {
		return 0, errors.New("the file is larger than announced")
	}
	k, err := c.Writer.Write(b)
	c.count.Add(int64(k))
	return k, err
}

// serveSave saves one file of an accepted transfer. It answers with the number
// of bytes so far, one per line, and "ok" with the file's name at the end. If the
// folder cannot be used it fails at once, and the page can still let the browser
// save the file.
func (n *node) serveSave(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID   string
		File int
		Name string
		Size int64
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil || len(req.ID) != 32 || strings.Trim(req.ID, "0123456789abcdef") != "" || req.File < 0 || req.Size < 0 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	dir, err := n.store.readyFolder()
	var part *os.File
	if err == nil {
		part, err = newPart(dir)
	}
	if err != nil {
		http.Error(w, "cannot save in this folder", http.StatusInsufficientStorage)
		return
	}
	defer os.Remove(part.Name()) // does nothing after a success
	defer part.Close()

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	out := &countingWriter{Writer: part, ctx: ctx, limit: req.Size}
	done := make(chan error, 1)
	go func() { done <- n.fetch(ctx, fmt.Sprintf("/get/%s/%d", req.ID, req.File), out) }()
	rc := http.NewResponseController(w)
	tick := time.NewTicker(300 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case err := <-done:
			if err == nil && out.count.Load() != req.Size {
				err = errors.New("the file is not complete")
			}
			if err = errors.Join(err, part.Close()); err != nil {
				return
			}
			markDownloaded(part.Name())
			if name, err := n.keep(part.Name(), dir, req.Name); err == nil {
				fmt.Fprintln(w, "ok", name)
			}
			return
		case <-tick.C:
			fmt.Fprintln(w, out.count.Load())
			if rc.Flush() != nil {
				cancel()
			}
		}
	}
}

// fetch gets a file from the host, which may be this node.
func (n *node) fetch(ctx context.Context, path string, to io.Writer) (err error) {
	n.mu.Lock()
	h, m := n.hub, n.member
	n.mu.Unlock()
	base := "http://localhost"
	if m != nil {
		base = "https://" + m.addr
	}
	r, err := http.NewRequestWithContext(ctx, "GET", base+path, nil)
	if err != nil {
		return err
	}
	code := 0
	if m == nil {
		defer func() { // the hub cuts a failed download this way
			if p := recover(); p == http.ErrAbortHandler {
				err = errors.New("the transfer was interrupted")
			} else if p != nil {
				panic(p)
			}
		}()
		d := &received{status{http.Header{}, http.StatusOK}, to}
		h.ServeHTTP(d, r)
		code = d.code
	} else {
		res, err := m.client.Do(r)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		if code = res.StatusCode; code == http.StatusOK {
			if _, err := io.Copy(to, res.Body); err != nil {
				return err
			}
		}
	}
	if code != http.StatusOK {
		return errors.New("the sender did not send the file")
	}
	return nil
}

// keep gives a complete file its name. It never replaces another file.
func (n *node) keep(part, dir, name string) (string, error) {
	n.keeping.Lock()
	defer n.keeping.Unlock()
	name = safeName(name, runtime.GOOS)
	stem, ext := splitName(name)
	for i := 2; ; i++ {
		_, err := os.Lstat(filepath.Join(dir, name))
		if os.IsNotExist(err) {
			break
		}
		if err != nil || i > 9999 {
			return "", errors.Join(err, errors.New("no free name"))
		}
		name = fmt.Sprintf("%s (%d)%s", stem, i, ext)
	}
	var err error
	for i := 0; i < 20; i++ { // on Windows, a virus scanner may be reading it
		if err = os.Rename(part, filepath.Join(dir, name)); err == nil {
			return name, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return "", err
}

func splitName(name string) (stem, ext string) {
	if ext = filepath.Ext(name); len(ext) > 20 || ext == name {
		ext = ""
	}
	return strings.TrimSuffix(name, ext), ext
}

// Explorer reads these as soon as it shows their folder, and some can make it
// connect to another computer. Browsers rename them too.
var shellFiles = []string{".lnk", ".scf", ".url", ".local", ".library-ms", ".searchconnector-ms", ".search-ms"}

// safeName makes a name that a file can have on this system, and that stays in
// its folder. The sender chose the name.
func safeName(name, system string) string {
	name = cleanName(name)
	if strings.HasPrefix(name, ".") { // it would be hidden
		name = "_" + name[1:]
	}
	if system == "windows" {
		name = strings.TrimRight(name, ". ") // Windows drops these, which could hide another ending
		device, _, _ := strings.Cut(strings.ToUpper(name), ".")
		device = strings.TrimRight(device, " ")
		number := strings.TrimPrefix(strings.TrimPrefix(device, "COM"), "LPT")
		if slices.Contains([]string{"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}, device) ||
			number != device && len([]rune(number)) == 1 && strings.Contains("0123456789¹²³", number) {
			name = "_" + name
		}
		if slices.Contains(shellFiles, strings.ToLower(filepath.Ext(name))) || strings.EqualFold(name, "desktop.ini") {
			name += ".download"
		}
	}
	// Most systems allow 255 bytes. Leave room for a number.
	stem, ext := splitName(name)
	for len(stem)+len(ext) > 240 {
		_, last := utf8.DecodeLastRuneInString(stem)
		stem = stem[:len(stem)-last]
	}
	return stem + ext
}
