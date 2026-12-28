package main

import (
	"context"
	"encoding/json"
	"golang.org/x/net/dns/dnsmessage"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestLocalAddress(t *testing.T) {
	for in, want := range map[string]string{"TinkerGlass-AbC123.local:47800": "tinkerglass-abc123.local", "my-goggles.local:47999": "my-goggles.local:47999", "1.2.local": "", "foo.com": "", "foo.local/": "", "-a.local": "", "a-.local": "", "foo.local:0": "", "foo.local:65536": "", "foo.local.": "", "foo.local:abc": ""} {
		if got := localEndpoint(in); got != want {
			t.Errorf("%s: got %q want %q", in, got, want)
		}
	}
}
func makeName(s string) dnsmessage.Name { return dnsmessage.MustNewName(s) }
func TestDiscoveryPacket(t *testing.T) {
	host := makeName("tinkerglass-abcdef.local.")
	inst := makeName("tinkerglass-abcdef._tinkerglass._tcp.local.")
	service := makeName(serviceName)
	addr := netip.MustParseAddr("192.168.4.20")
	rr := func(n dnsmessage.Name, typ dnsmessage.Type, body dnsmessage.ResourceBody) dnsmessage.Resource {
		return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: n, Type: typ, Class: dnsmessage.ClassINET, TTL: 10}, Body: body}
	}
	q := dnsmessage.Question{Name: service, Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET}
	msg := dnsmessage.Message{Header: dnsmessage.Header{ID: 42, Response: true}, Questions: []dnsmessage.Question{q}, Answers: []dnsmessage.Resource{rr(service, dnsmessage.TypePTR, &dnsmessage.PTRResource{PTR: inst})}, Additionals: []dnsmessage.Resource{rr(inst, dnsmessage.TypeSRV, &dnsmessage.SRVResource{Target: host, Port: 0}), rr(inst, dnsmessage.TypeTXT, &dnsmessage.TXTResource{TXT: []string{"txtvers=1", "id=abcdef"}}), rr(host, dnsmessage.TypeA, &dnsmessage.AResource{A: addr.As4()})}}
	packet, _ := msg.Pack()
	if got := discoveryPacket(packet, 42, q, addr); len(got) != 1 || got[0].Address != addr.String() || got[0].Hostname != "tinkerglass-abcdef.local" {
		t.Fatalf("got %+v", got)
	}
	if got := discoveryPacket(packet, 99, q, addr); len(got) != 0 {
		t.Fatal(got)
	}
	if got := discoveryPacket(packet, 42, q, netip.MustParseAddr("192.168.4.21")); len(got) != 0 {
		t.Fatal(got)
	}
	msg.Additionals[0].Body = &dnsmessage.SRVResource{Target: host, Port: 1234}
	packet, _ = msg.Pack()
	if got := discoveryPacket(packet, 42, q, addr); len(got) != 0 {
		t.Fatal(got)
	}
	if got := discoveryPacket([]byte{1, 2, 3}, 42, q, addr); len(got) != 0 {
		t.Fatal(got)
	}
}
func TestDiscoveryGate(t *testing.T) {
	b := newBridge("token", "", nil)
	calls := 0
	b.discover = func(ctx context.Context) ([]device, error) {
		calls++
		return []device{{Hostname: "goggles.local", Address: "192.168.4.20", ID: "abcdef"}}, nil
	}
	for _, tc := range []struct {
		origin, token string
		want          int
	}{{siteOrigin, "", 401}, {"https://evil.invalid", "Bearer token", 403}, {siteOrigin, "Bearer token", 200}} {
		w := httptest.NewRecorder()
		b.ServeHTTP(w, request("GET", "/v1/discover", listen, tc.origin, tc.token))
		if w.Code != tc.want {
			t.Fatal(w.Code, tc.want)
		}
		if tc.want == 200 {
			var v []device
			if json.Unmarshal(w.Body.Bytes(), &v) != nil || len(v) != 1 {
				t.Fatal(w.Body.String())
			}
		}
	}
	if calls != 1 {
		t.Fatal(calls)
	}
	b.resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.168.4.20")}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if got := b.resolveDestination(ctx, "goggles.local:47900"); got != "192.168.4.20:47900" {
		t.Fatal(got)
	}
	b.resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.168.4.21")}, nil
	}
	if got := b.resolveDestination(ctx, "goggles.local"); got != "192.168.4.21:47800" {
		t.Fatal(got)
	}
	b.resolve = func(context.Context, string) ([]netip.Addr, error) { return nil, context.DeadlineExceeded }
	if got := b.resolveDestination(ctx, "goggles.local"); got != "" {
		t.Fatal(got)
	}
	b.resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.168.4.20"), netip.MustParseAddr("192.168.4.21")}, nil
	}
	if got := b.resolveDestination(ctx, "goggles.local"); got != "" {
		t.Fatal(got)
	}
	b.resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	if got := b.resolveDestination(ctx, "goggles.local"); got != "" {
		t.Fatal(got)
	}
}
