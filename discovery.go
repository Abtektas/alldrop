package main

import (
	"net"
	"strconv"
	"strings"
	"time"
)

// A search is "ALLDROP2? <id>". A host answers "ALLDROP2! <id> <name>".
const (
	searchMsg = "ALLDROP2? "
	answerMsg = "ALLDROP2! "
	maxPeers  = 20
)

type peer struct{ id, name, addr string }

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

// findHosts asks the network for other computers that host. A broadcast is
// enough for most networks. Strict firewalls drop its answers, though, because
// they come from an address that was not asked. A sweep asks each of the 254
// nearest addresses instead, and later searches ask the known ones again.
func findHosts(self string, port int, wait time.Duration, known []peer, sweep bool) []peer {
	c, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return nil
	}
	defer c.Close()
	for _, p := range known {
		if a, err := net.ResolveUDPAddr("udp4", p.addr); err == nil {
			c.WriteToUDP([]byte(searchMsg+self), a)
		}
	}
	for _, i := range interfaces() {
		c.WriteToUDP([]byte(searchMsg+self), &net.UDPAddr{IP: i.broadcast, Port: port})
		for last := 1; sweep && last < 255; last++ {
			ip := net.IPv4(i.ip[0], i.ip[1], i.ip[2], byte(last))
			if !ip.Equal(i.ip) {
				c.WriteToUDP([]byte(searchMsg+self), &net.UDPAddr{IP: ip, Port: port})
			}
		}
	}
	deadline := time.Now().Add(wait)
	c.SetReadDeadline(deadline)
	var found []peer
	seen := map[string]bool{self: true}
	buf := make([]byte, 512)
	for time.Now().Before(deadline) && len(found) < maxPeers {
		n, from, err := c.ReadFromUDP(buf)
		if err != nil {
			continue // Windows reports "port unreachable" here; keep waiting
		}
		msg, ok := strings.CutPrefix(string(buf[:n]), answerMsg)
		id, name, _ := strings.Cut(msg, " ")
		if ok && !seen[id] && nearby(from) {
			seen[id] = true
			found = append(found, peer{id, shortName(name), net.JoinHostPort(from.IP.String(), strconv.Itoa(port))})
		}
	}
	return found
}

func (n *node) answerSearches() error {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{Port: n.port})
	if err != nil {
		return err
	}
	go func() {
		buf := make([]byte, 64)
		for {
			k, from, err := c.ReadFromUDP(buf)
			if err != nil {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			id, ok := strings.CutPrefix(string(buf[:k]), searchMsg)
			n.mu.Lock()
			hosting := n.hub != nil
			n.mu.Unlock()
			if ok && hosting && id != n.id && nearby(from) {
				c.WriteToUDP([]byte(answerMsg+n.id+" "+n.name), from)
			}
		}
	}()
	return nil
}
