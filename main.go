// AllDrop: send files between any devices on the same network.
// Each computer runs this program; phones and tablets join with a web browser.
package main

import (
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

var version = "dev"

func main() {
	port := flag.Int("port", 3737, "TCP and UDP port; the same on every computer")
	noOpen := flag.Bool("no-open", false, "do not open the web browser")
	plain := flag.Bool("http", false, "serve phones without encryption; only for those that refuse the certificate")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("alldrop", version)
		return
	}

	name, _ := os.Hostname()
	name = shortName(strings.TrimSuffix(name, ".local"))
	keys := openStore(configPath("keys.json"))
	open := func() {
		link := fmt.Sprintf("http://localhost:%d/#ticket=%s&name=%s", *port, keys.ticket(), url.QueryEscape(name))
		if *noOpen {
			fmt.Printf("\nThis computer's page (the link works once, for %d minutes):\n  %s\n", ticketTime/time.Minute, link)
			return
		}
		openBrowser(link)
	}
	ln, err := net.Listen("tcp", ":"+strconv.Itoa(*port))
	if err != nil {
		if runsHere(*port) {
			fmt.Println("AllDrop is already running on this computer.")
			open()
			return
		}
		fail(fmt.Errorf("%w\nIf another program uses port %d, choose one with: alldrop -port %d", err, *port, *port+1))
	}
	cert, err := loadCert()
	if err != nil {
		fail(err)
	}

	n := newNode(name, *port, *plain, cert, keys)
	n.announced = n.describe
	// Discovery is a convenience: without it, computers connect by address.
	if err := n.answerSearches(); err != nil {
		fmt.Fprintln(os.Stderr, "Warning: automatic discovery is off:", err)
	}
	failed := make(chan error)
	go func() { failed <- serve(ln, n, cert) }()

	fmt.Println("AllDrop is running. Keep this window open. Press Ctrl+C to stop.")
	n.step() // look for the others before showing the page
	n.describe("")
	open()
	go n.run()
	fail(<-failed)
}

// describe prints how other devices can join.
func (n *node) describe(host string) {
	if host != "" {
		fmt.Printf("\nConnected to %s.\n", host)
		return
	}
	n.mu.Lock()
	h := n.hub
	n.mu.Unlock()
	if h == nil {
		return // already a member
	}
	code, link := h.code, n.link()
	fmt.Println("\nYour other computers: start AllDrop on them. The code they ask for is on this computer's page.")
	fmt.Printf("A phone or guest: scan this, or open %s and enter the code.\n\n", link)
	if q, err := encodeQR(joinLink(link, code)); err == nil {
		fmt.Println(q.terminal())
	}
	if n.plain {
		fmt.Println("Warning: phones' files are NOT encrypted. Other people on this network could read them.")
		return
	}
	fmt.Println("The phone's browser warns once that the certificate is not known. To check it, compare its SHA-256:")
	fmt.Println(" ", fingerprint(n.cert))
}

func runsHere(port int) bool {
	c := http.Client{Timeout: 2 * time.Second}
	r, err := c.Get(fmt.Sprintf("http://127.0.0.1:%d/ping", port))
	if err != nil {
		return false
	}
	r.Body.Close()
	return r.Header.Get("Server") == "AllDrop"
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "Error:", err)
	if runtime.GOOS == "windows" {
		time.Sleep(10 * time.Second) // a double-clicked console closes at once otherwise
	}
	os.Exit(1)
}

// joinLink puts the code after "#", a part that browsers never send anywhere.
func joinLink(link, code string) string { return link + "/#code=" + code }

func openBrowser(link string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", link)
	case "darwin":
		// Other users can see a command's arguments, but not its input.
		cmd = exec.Command("osascript")
		cmd.Stdin = strings.NewReader(`open location "` + link + `"`)
		if cmd.Run() != nil { // wait, because this program may be about to end
			fmt.Printf("\nThe browser did not open. Open this page yourself; the link works once:\n  %s\n", link)
		}
		return
	default:
		cmd = exec.Command("xdg-open", link)
	}
	if cmd.Start() == nil {
		go cmd.Wait()
	}
}
