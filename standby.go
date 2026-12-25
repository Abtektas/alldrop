package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// AllDrop can start with the computer and wait without a page. Then the program
// itself stands in for the page: others see this computer and can offer files.
// The first offer opens the page, which takes the stand-in's place and so gets
// the offer.

const (
	pageGone   = 2 * time.Second  // a page that reloads is back sooner
	askedAgain = 20 * time.Second // before another offer opens another page
)

// takeStandby gives a new page the place of the stand-in, if there is one.
func (n *node) takeStandby() (joined []byte) {
	n.mu.Lock()
	defer n.mu.Unlock()
	joined, n.standby = n.standby, nil
	return joined
}

func (n *node) needsStandby() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.pages == 0 && time.Since(n.pageLeft) > pageGone
}

// stand runs until the program ends. It shows the page with open.
func (n *node) stand(open func()) {
	for ; ; time.Sleep(500 * time.Millisecond) {
		if n.stay.Load() && n.needsStandby() {
			n.standOnce("http://127.0.0.1:"+strconv.Itoa(n.port), open)
		}
	}
}

// standOnce joins like a page and waits for offers, until a page takes over,
// the host changes, or AllDrop should no longer wait.
func (n *node) standOnce(base string, open func()) {
	ask := func(method, path string) (*http.Response, error) {
		r, err := http.NewRequest(method, base+path, nil)
		if err != nil {
			return nil, err
		}
		r.Header.Set("X-Key", n.ownerKey)
		return http.DefaultClient.Do(r)
	}
	r, err := ask("POST", "/join?standby")
	if err != nil {
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1024))
	r.Body.Close()
	var joined struct{ Token string }
	if err != nil || r.StatusCode != http.StatusOK || json.Unmarshal(body, &joined) != nil {
		return
	}
	events, err := ask("GET", "/events?token="+url.QueryEscape(joined.Token)+"&name="+url.QueryEscape(n.store.name(n.name)))
	if err != nil {
		return
	}
	defer events.Body.Close()
	if events.StatusCode != http.StatusOK {
		return
	}
	n.mu.Lock()
	n.standby = body
	n.mu.Unlock()
	defer func() {
		n.mu.Lock()
		if bytes.Equal(n.standby, body) {
			n.standby = nil
		}
		n.mu.Unlock()
	}()
	var asked time.Time
	lines := bufio.NewScanner(events.Body)
	lines.Buffer(nil, maxQueue)
	for lines.Scan() { // at least the host's sign of life every 10 seconds
		if !n.stay.Load() {
			return
		}
		if strings.TrimSpace(lines.Text()) == "event: offer" && time.Since(asked) > askedAgain {
			asked = time.Now()
			open()
		}
	}
}
