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
		if !*noOpen {
			openBrowser(*port, keys.Local, name)
		}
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
	n.mu.Lock()
	hosting := n.hub != nil
	n.mu.Unlock()
	if hosting {
		n.describe("")
	}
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
	code := n.hub.guard.code
	n.mu.Unlock()
	link := n.link()
	fmt.Printf("\nAnother computer: start AllDrop on it. If it asks for a code, enter %s\n", code)
	fmt.Printf("A phone: scan this, or open %s and enter the code.\n\n", link)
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

// openBrowser opens this computer's own page, which needs no code.
func openBrowser(port int, key, name string) {
	link := fmt.Sprintf("http://localhost:%d/#key=%s&name=%s", port, key, url.QueryEscape(name))
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", link)
	case "darwin":
		cmd = exec.Command("open", link)
	default:
		cmd = exec.Command("xdg-open", link)
	}
	if cmd.Start() == nil {
		go cmd.Wait()
	}
}
