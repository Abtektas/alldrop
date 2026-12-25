// AllDrop: send files between any devices on the same network.
// Each computer runs this program; phones and tablets join with a web browser.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

var version = "dev"

const defaultPort = 3737

// inApp is set where AllDrop starts without a terminal but cannot know it.
const inApp = "ALLDROP_IN_APP"

func main() {
	port := flag.Int("port", defaultPort, "TCP and UDP port; the same on every computer")
	noOpen := flag.Bool("no-open", false, "do not open the web browser")
	plain := flag.Bool("http", false, "serve phones without encryption; only for those that refuse the certificate")
	showVersion := flag.Bool("version", false, "print the version and exit")
	shortcuts := flag.String("shortcuts", "", "add an icon and a right-click menu entry, in \"en\" or \"tr\", or \"remove\" them")
	to := flag.String("to", "", "send the files to the device with this name, as soon as it is connected")
	background := flag.Bool("background", false, "wait for files without opening the page")
	autostart := flag.String("autostart", "", "\"on\" or \"off\": start with the computer, in the background")
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "Usage: alldrop [options] [files to send]")
		flag.PrintDefaults()
	}
	flag.Parse()
	windowed := prepare()
	updated := os.Getenv(justUpdated) != ""
	os.Unsetenv(justUpdated) // not for the browser and others that this run starts
	if *showVersion {
		fmt.Println("alldrop", version)
		return
	}
	if *shortcuts != "" || *autostart != "" {
		var err error
		if *shortcuts != "" {
			err = setShortcuts(*shortcuts, openStore(configPath("keys.json")))
		}
		switch *autostart {
		case "":
		case "on", "off":
			err = errors.Join(err, setAutostart(*autostart == "on"))
		default:
			err = errors.New(`-autostart: use "on" or "off"`)
		}
		if err != nil {
			fail(err)
		}
		return
	}
	if windowed && !updated {
		preferNewerCopy()
	}
	var files []string
	for _, f := range flag.Args() {
		if path, err := filepath.Abs(f); err == nil {
			files = append(files, path)
		}
	}

	name, _ := os.Hostname()
	name = shortName(strings.TrimSuffix(name, ".local"))
	keys := openStore(configPath("keys.json"))
	open := func(run string) {
		link := fmt.Sprintf("http://127.0.0.1:%d/#ticket=%s&name=%s", *port, keys.ticket(run), url.QueryEscape(name))
		if updated {
			link += "&updated=" + version
		}
		if *noOpen {
			fmt.Printf("\nThis computer's page (the link works once, for %d minutes):\n  %s\n", ticketTime/time.Minute, link)
			return
		}
		if openBrowser(link) != nil {
			notify("The browser did not open. Open this page yourself; the link works once:\n" + link)
		}
	}
	listen := func() (net.Listener, error) { return net.Listen("tcp", ":"+strconv.Itoa(*port)) }
	ln, err := listen()
	replaces := updated
	if err != nil && !updated {
		if i := runsHere(*port, keys); i.Run != "" && i.isOlder() {
			replaces = i.retire(*port, keys) == nil
		}
	}
	for end := time.Now().Add(15 * time.Second); err != nil && replaces && time.Now().Before(end); { // the old version needs a moment to end
		time.Sleep(200 * time.Millisecond)
		ln, err = listen()
	}
	if err != nil {
		if run := runsHere(*port, keys).Run; run != "" {
			fmt.Println("AllDrop is already running on this computer.")
			if *background {
				return
			}
			if len(files) > 0 {
				fresh, err := handOver(*port, keys, run, files, *to)
				if err != nil {
					fail(err)
				}
				if !fresh { // the page for the files before these shows them
					return
				}
			}
			open(run)
			return
		}
		fail(fmt.Errorf("%w\nAnother program, another user or an older AllDrop uses port %d. Stop it, or choose a port with: alldrop -port %d", err, *port, *port+1))
	}
	cert, err := loadCert()
	if err != nil {
		fail(err)
	}

	n := newNode(name, *port, *plain || keys.phones() == "plain", cert, keys)
	n.announced = n.describe
	if !*noOpen {
		n.openPage = func() { open(n.id) }
	}
	if len(files) > 0 {
		n.pick(files, *to)
	}
	n.stay.Store(*background || hasAutostart())
	go func() {
		removeOldVersion()
		updateCopy()
	}()
	// Discovery is a convenience: without it, computers connect by address.
	if err := n.answerSearches(); err != nil {
		fmt.Fprintln(os.Stderr, "Warning: automatic discovery is off:", err)
	}
	failed := make(chan error)
	go func() { failed <- serve(ln, n, cert) }()

	fmt.Println("AllDrop is running. Keep this window open. Press Ctrl+C to stop.")
	looked := make(chan struct{})
	go func() {
		n.step()
		close(looked)
		n.run()
	}()
	select { // look for the others before showing the page, but not for long
	case <-looked:
	case <-time.After(3 * time.Second):
	}
	n.describe("")
	if !*background {
		open(n.id)
	}
	go n.stand(func() { open(n.id) })
	if windowed && !*noOpen {
		go n.quitWhenUnused()
	}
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
	code, link := h.guestCode(), n.link()
	fmt.Println("\nYour other computers: start AllDrop on them. The code they ask for is on this computer's page.")
	fmt.Printf("A phone or guest: scan this, or open %s and enter the code.\n\n", link)
	if q, err := encodeQR(joinLink(link, code)); err == nil {
		fmt.Println(q.terminal())
	}
	if n.plain.Load() {
		fmt.Println("Warning: phones' files are NOT encrypted. Other people on this network could read them.")
		return
	}
	fmt.Println("The phone's browser warns once that the certificate is not known. To check it, compare its SHA-256:")
	fmt.Println(" ", fingerprint(n.cert))
}

// runsHere finds this user's AllDrop that has the port, if there is one. Any
// program can say that it is AllDrop, so it must prove that it knows our secret.
func runsHere(port int, keys *store) instance {
	c := http.Client{Timeout: 2 * time.Second}
	nonce := newID()
	r, err := c.Get(fmt.Sprintf("http://127.0.0.1:%d/local/instance?nonce=%s", port, nonce))
	if err != nil {
		return instance{}
	}
	defer r.Body.Close()
	var i instance
	if json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&i) != nil ||
		!sameProof(i.Proof, keys.proveInstance(port, i.Run, nonce)) {
		return instance{}
	}
	return i
}

func fail(err error) {
	notify("Error: " + err.Error())
	os.Exit(1)
}

// joinLink puts the code after "#", a part that browsers never send anywhere.
func joinLink(link, code string) string { return link + "/#code=" + code }
