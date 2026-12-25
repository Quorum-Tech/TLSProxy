package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestIsPublic(t *testing.T) {
	for ip, want := range map[string]bool{
		"93.184.215.14": true, "1.1.1.1": true, "172.15.255.255": true, "172.32.0.1": true, "100.63.255.255": true, "100.128.0.1": true, "2606:4700::1111": true, "2a01:4f8::1": true,
		"127.0.0.1": false, "127.8.9.1": false, "0.0.0.0": false, "10.1.2.3": false, "172.17.0.1": false, "172.31.255.255": false, "192.168.1.1": false, "169.254.169.254": false,
		"100.64.0.1": false, "100.100.100.200": false, "192.0.0.192": false, "198.18.0.1": false, "224.0.0.1": false, "255.255.255.255": false,
		"::": false, "::1": false, "::ffff:127.0.0.1": false, "::ffff:10.0.0.1": false, "::127.0.0.1": false, "fe80::1%en0": false, "fd00:ec2::254": false, "ff02::1": false,
		"64:ff9b::7f00:1": false, "2002:7f00:1::": false, "2001::1": false, "2001:db8::1": false,
	} {
		if got := isPublic(netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s: got %t, want %t", ip, got, want)
		}
	}
	// a public IPv4 address stays public in its IPv6 form
	if !isPublic(netip.MustParseAddr("::ffff:1.1.1.1")) {
		t.Error("::ffff:1.1.1.1 is 1.1.1.1")
	}
}

func dialTo(addr string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", addr)
	}
}

// guarded turns the check on for one test and returns a loopback server that counts its visitors.
func guarded(t *testing.T) (port string, hits *atomic.Int32) {
	t.Helper()
	allowPrivate = false
	t.Cleanup(func() { allowPrivate = true })
	hits = &atomic.Int32{}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// counts connections, not requests: a TLS hello to a private service is already too much
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			c.Close()
		}
	}()
	t.Cleanup(func() { l.Close() })
	_, port, _ = net.SplitHostPort(l.Addr().String())
	return port, hits
}

func TestPrivateAddressesAreNeverConnectedTo(t *testing.T) {
	port, hits := guarded(t)
	for _, scheme := range []string{"http", "https"} {
		for _, host := range []string{"127.0.0.1", "localhost", "2130706433", "0x7f.1", "0177.0.0.1", "127.1", "0.0.0.0", "0", "[::1]", "[::ffff:127.0.0.1]", "[::]"} {
			for _, preset := range []string{"", "navigate"} {
				rec := call(t, map[string]any{"url": scheme + "://" + host + ":" + port + "/", "preset": preset, "isolated": true, "timeoutSeconds": 3})
				if rec.Code == 200 {
					t.Errorf("%s %s %q was fetched", scheme, host, preset)
				}
				if (host == "127.0.0.1" || host == "localhost") && (rec.Code != 403 || !strings.Contains(rec.Body.String(), "address_not_public")) {
					t.Errorf("%s %s %q: %d %s", scheme, host, preset, rec.Code, rec.Body)
				}
			}
		}
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("%d connections reached loopback", n)
	}
}

// A name that is public when it is first looked up and private afterwards, as in DNS rebinding.
func TestNameThatChangesItsAnswer(t *testing.T) {
	port, hits := guarded(t)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	var asked atomic.Int32
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(buf[:n]) != nil || len(m.Questions) == 0 {
				continue
			}
			m.Response = true
			m.Additionals = nil
			if q := m.Questions[0]; q.Type == dnsmessage.TypeA {
				ip := [4]byte{127, 0, 0, 1}
				if asked.Add(1) == 1 {
					ip = [4]byte{93, 184, 215, 14}
				}
				m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class}, Body: &dnsmessage.AResource{A: ip}}}
			}
			out, _ := m.Pack()
			pc.WriteTo(out, from)
		}
	}()
	old := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: dialTo(pc.LocalAddr().String())}
	defer func() { net.DefaultResolver = old }()
	// the caller's own check: public, so it hands the name on
	if ips, err := net.LookupHost("rebind.example"); err != nil || ips[0] != "93.184.215.14" {
		t.Fatalf("the first answer should be public: %v %v", ips, err)
	}
	rec := call(t, map[string]any{"url": "http://rebind.example:" + port + "/", "preset": "navigate", "timeoutSeconds": 3})
	if rec.Code != 403 || hits.Load() != 0 {
		t.Errorf("got %d %s and %d connections", rec.Code, rec.Body, hits.Load())
	}
	if asked.Load() < 2 {
		t.Error("the name was not looked up again, so this shows nothing")
	}
}

func TestRedirectToPrivateAddress(t *testing.T) {
	port, hits := guarded(t)
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:"+port+"/", 302)
	}))
	defer first.Close()
	// the first server stands for a public site
	_, exemptPort, _ = net.SplitHostPort(first.Listener.Addr().String())
	defer func() { exemptPort = "" }()
	for _, preset := range []string{"", "navigate"} {
		rec := call(t, map[string]any{"url": first.URL, "preset": preset, "timeoutSeconds": 3})
		if rec.Code != 403 || hits.Load() != 0 {
			t.Errorf("preset %q: got %d %s and %d connections", preset, rec.Code, rec.Body, hits.Load())
		}
	}
}
