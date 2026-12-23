package main

import (
	"net"
	"strconv"
	"time"
)

const (
	searchMsg = "ALLDROP1?"
	answerMsg = "ALLDROP1!"
)

type iface struct{ ip, broadcast net.IP }

// interfaces lists the IPv4 networks this computer is on. Point-to-point links
// (most VPNs) are left out because other local devices cannot reach them.
func interfaces() []iface {
	var out []iface
	all, _ := net.Interfaces()
	for _, i := range all {
		if i.Flags&net.FlagUp == 0 || i.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok || n.IP.To4() == nil || len(n.Mask) != net.IPv4len {
				continue
			}
			ip, b := n.IP.To4(), make(net.IP, net.IPv4len)
			for k := range b {
				b[k] = ip[k] | ^n.Mask[k]
			}
			out = append(out, iface{ip, b})
		}
	}
	return out
}

// localIPs returns this computer's addresses, the most likely one first.
func localIPs() []string {
	var ips []string
	for _, i := range interfaces() {
		ips = append(ips, i.ip.String())
	}
	// "Connecting" UDP sends nothing; it only asks the system for its main route.
	if c, err := net.Dial("udp4", "192.0.2.1:9"); err == nil {
		main := c.LocalAddr().(*net.UDPAddr).IP.String()
		c.Close()
		for k, ip := range ips {
			if ip == main {
				ips[0], ips[k] = ips[k], ips[0]
			}
		}
	}
	return ips
}

// findHost asks the network for a running AllDrop and returns its address.
func findHost(port int, wait time.Duration) string {
	c, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return ""
	}
	defer c.Close()
	targets := []net.IP{net.IPv4(127, 0, 0, 1)}
	for _, i := range interfaces() {
		targets = append(targets, i.broadcast)
	}
	for _, ip := range targets {
		c.WriteToUDP([]byte(searchMsg), &net.UDPAddr{IP: ip, Port: port})
	}
	deadline := time.Now().Add(wait)
	c.SetReadDeadline(deadline)
	buf := make([]byte, 64)
	for time.Now().Before(deadline) {
		n, from, err := c.ReadFromUDP(buf)
		if err != nil {
			continue // Windows reports "port unreachable" here; keep waiting
		}
		if string(buf[:n]) == answerMsg {
			return net.JoinHostPort(from.IP.String(), strconv.Itoa(port))
		}
	}
	return ""
}

func answerSearches(port int) error {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{Port: port})
	if err != nil {
		return err
	}
	go func() {
		buf := make([]byte, 64)
		for {
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			if string(buf[:n]) == searchMsg {
				c.WriteToUDP([]byte(answerMsg), from)
			}
		}
	}()
	return nil
}
