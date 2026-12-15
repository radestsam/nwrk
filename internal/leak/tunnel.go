package leak

import (
	"context"
	"fmt"
	"net"
	"runtime"
	"strings"
)

// RouteLooker finds the interface that the operating system uses to reach
// an address. It sends no traffic that carries data.
type RouteLooker interface {
	// Interface returns the name of the outgoing interface for the family. It returns ErrNotRoutable when the family
	// has no route.
	Interface(ctx context.Context, f Family, ip net.IP) (Iface, error)
}

// Iface is an interface as the route lookup sees it.
type Iface struct {
	Name string
}

// tunnelPrefixes are interface name prefixes of common tunnels.
var tunnelPrefixes = []string{"utun", "tun", "tap", "wg", "ppp", "ipsec", "gpd", "tailscale", "nordlynx", "wintun"}

// tunnelWords are whole words in a Windows interface name. A word may end in
// digits, as in "tap0".
var tunnelWords = map[string]bool{"wireguard": true, "wintun": true, "tap": true, "openvpn": true, "vpn": true}

// transitionAdapters are IPv6 transition adapters on Windows. They are
// not VPNs, although their names can contain "tap" or "tunnel".
var transitionAdapters = []string{"isatap", "teredo", "6to4"}

// TunnelLikely reports whether the interface looks like a tunnel. This is
// a hint from names, never proof.
func TunnelLikely(goos string, i Iface) bool {
	name := strings.ToLower(i.Name)
	for _, p := range tunnelPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	if goos == "windows" {
		for _, t := range transitionAdapters {
			if strings.Contains(name, t) {
				return false
			}
		}
		words := strings.FieldsFunc(name, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
		})
		for _, w := range words {
			if tunnelWords[strings.TrimRight(w, "0123456789")] {
				return true
			}
		}
	}
	return false
}

// OSRoutes looks up routes with the kernel. It dials UDP, which sends no
// packet, and reads the local address that the kernel chose.
type OSRoutes struct {
	// Dial is net.Dialer.DialContext by default. Tests replace it.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Interfaces is net.Interfaces by default.
	Interfaces func() ([]net.Interface, error)
	// Addrs returns the addresses of an interface. Default: Interface.Addrs.
	Addrs func(net.Interface) ([]net.Addr, error)
}

// Interface implements RouteLooker.
func (r OSRoutes) Interface(ctx context.Context, f Family, ip net.IP) (Iface, error) {
	dial := r.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	network, port := "udp4", "9"
	if f == IPv6 {
		network = "udp6"
	}
	addr := net.JoinHostPort(ip.String(), port)
	c, err := dial(ctx, network, addr)
	if err != nil {
		if notRoutable(err) {
			return Iface{}, ErrNotRoutable
		}
		return Iface{}, err
	}
	defer c.Close()
	local, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok {
		return Iface{}, fmt.Errorf("unexpected local address %v", c.LocalAddr())
	}
	list := r.Interfaces
	if list == nil {
		list = net.Interfaces
	}
	ifs, err := list()
	if err != nil {
		return Iface{}, err
	}
	addrsOf := r.Addrs
	if addrsOf == nil {
		addrsOf = func(i net.Interface) ([]net.Addr, error) { return i.Addrs() }
	}
	for _, i := range ifs {
		as, err := addrsOf(i)
		if err != nil {
			continue
		}
		for _, a := range as {
			var got net.IP
			switch v := a.(type) {
			case *net.IPNet:
				got = v.IP
			case *net.IPAddr:
				got = v.IP
			}
			if got != nil && got.Equal(local.IP) {
				return Iface{Name: i.Name}, nil
			}
		}
	}
	return Iface{}, fmt.Errorf("no interface owns the address %s", local.IP)
}

// hostGOOS is runtime.GOOS. Tests may replace it.
var hostGOOS = runtime.GOOS
