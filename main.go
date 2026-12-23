// AllDrop: send files between any devices on the same network.
// One computer runs this program; every device joins with a web browser.
package main

import (
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"syscall"
	"time"
)

var version = "dev"

func main() {
	port := flag.Int("port", 3737, "TCP and UDP port")
	noOpen := flag.Bool("no-open", false, "do not open the web browser")
	host := flag.Bool("host", false, "always host, even if AllDrop already runs on this network")
	plain := flag.Bool("http", false, "do not encrypt; only for devices that refuse the certificate")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("alldrop", version)
		return
	}

	if !*host {
		if addr := findHost(*port, time.Second); addr != "" {
			link := "http://" + addr // the host redirects to HTTPS if it uses it
			fmt.Println("AllDrop is already running on this network. Join it at", link)
			fmt.Println("Enter the code shown on that computer, and only if you know whose it is.")
			if !*noOpen {
				openBrowser(link, "")
			}
			return
		}
	}

	ln, err := net.Listen("tcp", ":"+strconv.Itoa(*port))
	if err != nil {
		fatal(err, *port)
	}
	// Discovery is a convenience: without it, devices can still use the link.
	if err := answerSearches(*port); err != nil {
		fmt.Fprintln(os.Stderr, "Warning: automatic discovery is off:", err)
	}

	ips := localIPs()
	if len(ips) == 0 {
		ips = []string{"127.0.0.1"}
		fmt.Println("Warning: no network connection found.")
	}
	scheme := "https://"
	var cert *tls.Certificate
	if *plain {
		scheme = "http://"
	} else {
		c, err := loadCert()
		if err != nil {
			fatal(err, *port)
		}
		cert = &c
	}
	code := newCode()
	link := scheme + net.JoinHostPort(ips[0], strconv.Itoa(*port))
	fmt.Printf("\nAllDrop is running. On your other devices, scan this or open the link:\n\n  Link  %s\n  Code  %s\n\n", link, code)
	if q, err := encodeQR(joinLink(link, code)); err == nil {
		fmt.Println(q.terminal())
	}
	for _, ip := range ips[1:] {
		fmt.Printf("If that link does not work, try %s%s\n", scheme, net.JoinHostPort(ip, strconv.Itoa(*port)))
	}
	if cert != nil {
		fmt.Println("Browsers will warn once that the certificate is not known. To check it, compare its SHA-256:")
		fmt.Println(" ", fingerprint(*cert))
	} else {
		fmt.Println("Warning: files are NOT encrypted. Other people on this network could read them.")
	}
	fmt.Println("Keep this window open. Press Ctrl+C to stop.")

	if !*noOpen {
		openBrowser("http://localhost:"+strconv.Itoa(*port), code)
	}
	fatal(serve(ln, newHub(link, code), cert), *port)
}

func fatal(err error, port int) {
	if errors.Is(err, syscall.EADDRINUSE) {
		fmt.Fprintf(os.Stderr, "Port %d is used by another program. Try: alldrop -port %d\n", port, port+1)
	} else {
		fmt.Fprintln(os.Stderr, "Error:", err)
	}
	if runtime.GOOS == "windows" {
		time.Sleep(10 * time.Second) // a double-clicked console closes at once otherwise
	}
	os.Exit(1)
}

// joinLink puts the code after "#", a part that browsers never send anywhere.
func joinLink(link, code string) string { return link + "/#code=" + code }

// openBrowser passes the computer's name along so the page can show it.
func openBrowser(link, code string) {
	link = joinLink(link, code)
	if name, err := os.Hostname(); err == nil {
		link += "&name=" + url.QueryEscape(name)
	}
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
