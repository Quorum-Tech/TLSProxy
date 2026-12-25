package main

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"syscall"
)

// allowPrivate lets requests reach any address, for tests against a local server. Never set
// it on a server that fetches addresses strangers choose.
var allowPrivate = os.Getenv("TLSPROXY_ALLOW_PRIVATE") == "1"

var errNotPublic = errors.New("address_not_public")

// reserved are the parts of the address space that are not places on the public internet.
// Kept the same as kerf's src/net/public.ts.
var reserved = prefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
	"192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
	"224.0.0.0/4", "240.0.0.0/4",
	// inside 2000::/3, but reserved, documentation, or an IPv4 address in disguise (Teredo, 6to4)
	"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20",
)

// globalV6 is global unicast. Loopback, link-local, unique-local, multicast and NAT64 lie outside it.
var globalV6 = netip.MustParsePrefix("2000::/3")

func prefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

func isPublic(ip netip.Addr) bool {
	// ::ffff:127.0.0.1 is 127.0.0.1 to the kernel
	ip = ip.Unmap().WithZone("")
	if ip.Is6() && !globalV6.Contains(ip) {
		return false
	}
	for _, p := range reserved {
		if p.Contains(ip) {
			return false
		}
	}
	return ip.IsValid()
}

// publicOnly refuses a connection to an address that is not public. The dialer calls it with
// the address it is about to connect to, after the name was resolved, so it does not matter
// what the name said when somebody else looked it up: not at the first request, not at a
// redirect, and not when the name's owner answers differently every time.
var exemptPort string // a test's stand-in for a public site; never set outside tests

func publicOnly(_, address string, _ syscall.RawConn) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return errNotPublic
	}
	if exemptPort != "" && port == exemptPort {
		return nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !isPublic(ip) {
		return errNotPublic
	}
	return nil
}
