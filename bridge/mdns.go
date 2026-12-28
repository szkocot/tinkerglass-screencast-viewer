package main

// The network mod implements legacy-unicast mDNS responses to queries from
// non-5353 ports. A short query on each eligible interface avoids sharing the
// OS responder's multicast listener or involving the ordinary DNS resolver.
import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/ipv4"
)

const serviceName = "_tinkerglass._tcp.local."
const discoveryTime = 1500 * time.Millisecond

var hostPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.local$`)
var idPattern = regexp.MustCompile(`^[0-9a-f]{6}$`)

type device struct {
	Hostname string `json:"hostname"`
	Address  string `json:"address"`
	ID       string `json:"id"`
}

func localEndpoint(raw string) string {
	h, p, has := strings.Cut(strings.ToLower(raw), ":")
	if !hostPattern.MatchString(h) {
		return ""
	}
	if !has {
		return h
	}
	if len(p) > 5 || !validPort(p) {
		return ""
	}
	port, err := strconv.Atoi(p)
	if err != nil {
		return ""
	}
	if port == 47800 {
		return h
	}
	return fmt.Sprintf("%s:%d", h, port)
}

func private4(a netip.Addr) bool { return a.Is4() && a.IsPrivate() }

func responseRecords(packet []byte, id uint16, q dnsmessage.Question) []dnsmessage.Resource {
	if len(packet) < 12 || len(packet) > 8192 || binary.BigEndian.Uint16(packet[4:6]) != 1 || int(binary.BigEndian.Uint16(packet[6:8]))+int(binary.BigEndian.Uint16(packet[8:10]))+int(binary.BigEndian.Uint16(packet[10:12])) > 64 {
		return nil
	}
	var m dnsmessage.Message
	if m.Unpack(packet) != nil || !m.Response || m.Truncated || m.ID != id || m.OpCode != 0 || m.RCode != dnsmessage.RCodeSuccess || len(m.Questions) != 1 || !strings.EqualFold(m.Questions[0].Name.String(), q.Name.String()) || m.Questions[0].Type != q.Type || m.Questions[0].Class != q.Class {
		return nil
	}
	if len(m.Answers)+len(m.Additionals) > 64 {
		return nil
	}
	return append(m.Answers, m.Additionals...)
}
func liveRecord(r dnsmessage.Resource) bool {
	return r.Header.TTL > 0 && r.Header.Class&0x7fff == dnsmessage.ClassINET
}
func addressRecord(records []dnsmessage.Resource, host string, source netip.Addr) bool {
	if !private4(source) {
		return false
	}
	for _, r := range records {
		if !liveRecord(r) || !strings.EqualFold(r.Header.Name.String(), host) {
			continue
		}
		if a, ok := r.Body.(*dnsmessage.AResource); ok && netip.AddrFrom4(a.A) == source {
			return true
		}
	}
	return false
}
func discoveryPacket(packet []byte, id uint16, q dnsmessage.Question, source netip.Addr) []device {
	records := responseRecords(packet, id, q)
	var out []device
	for _, r := range records {
		ptr, ok := r.Body.(*dnsmessage.PTRResource)
		if !ok || !liveRecord(r) || !strings.EqualFold(r.Header.Name.String(), serviceName) {
			continue
		}
		inst := strings.ToLower(ptr.PTR.String())
		if !strings.HasSuffix(inst, "."+serviceName) {
			continue
		}
		h := strings.TrimSuffix(inst, "."+serviceName) + ".local"
		if !hostPattern.MatchString(h) || !addressRecord(records, h+".", source) {
			continue
		}
		var srvOK, versionOK bool
		var ident string
		for _, rec := range records {
			if !liveRecord(rec) || !strings.EqualFold(rec.Header.Name.String(), inst) {
				continue
			}
			switch v := rec.Body.(type) {
			case *dnsmessage.SRVResource:
				if v.Port == 0 && strings.EqualFold(v.Target.String(), h+".") {
					srvOK = true
				}
			case *dnsmessage.TXTResource:
				for _, field := range v.TXT {
					if field == "txtvers=1" {
						versionOK = true
					}
					if strings.HasPrefix(field, "id=") && idPattern.MatchString(field[3:]) {
						ident = field[3:]
					}
				}
			}
		}
		if srvOK && versionOK && ident != "" {
			out = append(out, device{h, source.String(), ident})
		}
	}
	return out
}

type mdnsReply struct {
	data   []byte
	source netip.Addr
	id     uint16
	q      dnsmessage.Question
}

func queryMDNS(ctx context.Context, name string, typ dnsmessage.Type, collect func(mdnsReply)) error {
	ctx, cancel := context.WithTimeout(ctx, discoveryTime)
	defer cancel()
	q := dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}
	interfaces, err := net.Interfaces()
	if err != nil {
		return err
	}
	replies := make(chan mdnsReply, 128)
	done := make(chan struct{}, 16)
	started := 0
	for _, iface := range interfaces {
		if started >= 16 {
			break
		}
		if iface.Flags&(net.FlagUp|net.FlagMulticast) != (net.FlagUp|net.FlagMulticast) || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, _ := iface.Addrs()
		for _, address := range addresses {
			if started >= 16 {
				break
			}
			prefix, err := netip.ParsePrefix(address.String())
			if err != nil || !private4(prefix.Addr()) {
				continue
			}
			started++
			go func(iface net.Interface, prefix netip.Prefix) {
				defer func() { done <- struct{}{} }()
				conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: prefix.Addr().AsSlice()})
				if err != nil {
					return
				}
				defer conn.Close()
				stop := context.AfterFunc(ctx, func() { conn.Close() })
				defer stop()
				deadline, _ := ctx.Deadline()
				conn.SetDeadline(deadline)
				p := ipv4.NewPacketConn(conn)
				if p.SetMulticastInterface(&iface) != nil || p.SetMulticastTTL(255) != nil {
					return
				}
				var b [2]byte
				if _, err := rand.Read(b[:]); err != nil {
					return
				}
				id := binary.BigEndian.Uint16(b[:])
				if id == 0 {
					id = 1
				}
				request := dnsmessage.Message{Header: dnsmessage.Header{ID: id}, Questions: []dnsmessage.Question{q}}
				packet, err := request.Pack()
				if err != nil {
					return
				}
				_, err = conn.WriteToUDP(packet, &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353})
				if err != nil {
					return
				}
				buf := make([]byte, 8193)
				for count := 0; count < 128; count++ {
					n, from, err := conn.ReadFromUDPAddrPort(buf)
					if err != nil {
						return
					}
					a := from.Addr().Unmap()
					if from.Port() != 5353 || !private4(a) || !prefix.Contains(a) || n > 8192 {
						continue
					}
					data := append([]byte(nil), buf[:n]...)
					select {
					case replies <- mdnsReply{data, a, id, q}:
					case <-ctx.Done():
						return
					}
				}
			}(iface, prefix)
		}
	}
	for started > 0 {
		select {
		case r := <-replies:
			collect(r)
		case <-done:
			started--
		case <-ctx.Done():
			// Already queued responses still belong to this bounded query.
			for {
				select {
				case r := <-replies:
					collect(r)
				default:
					return nil
				}
			}
		}
	}
	for {
		select {
		case r := <-replies:
			collect(r)
		default:
			return nil
		}
	}
}
func discoverDevices(ctx context.Context) ([]device, error) {
	result := map[device]bool{}
	err := queryMDNS(ctx, serviceName, dnsmessage.TypePTR, func(r mdnsReply) {
		for _, d := range discoveryPacket(r.data, r.id, r.q, r.source) {
			if len(result) < 64 {
				result[d] = true
			}
		}
	})
	out := make([]device, 0, len(result))
	for d := range result {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Hostname == out[j].Hostname {
			return out[i].Address < out[j].Address
		}
		return out[i].Hostname < out[j].Hostname
	})
	return out, err
}
func resolveLocal(ctx context.Context, host string) ([]netip.Addr, error) {
	if !hostPattern.MatchString(host) {
		return nil, fmt.Errorf("invalid hostname")
	}
	result := map[netip.Addr]bool{}
	err := queryMDNS(ctx, host+".", dnsmessage.TypeA, func(r mdnsReply) {
		if addressRecord(responseRecords(r.data, r.id, r.q), host+".", r.source) {
			result[r.source] = true
		}
	})
	var out []netip.Addr
	for addr := range result {
		out = append(out, addr)
	}
	return out, err
}
func (b *bridge) resolveDestination(ctx context.Context, raw string) string {
	if ip := destination(raw); ip != "" {
		return ip
	}
	ep := localEndpoint(raw)
	if ep == "" {
		return ""
	}
	host, port, has := strings.Cut(ep, ":")
	if !has {
		port = "47800"
	}
	addresses, err := b.resolve(ctx, host)
	if err != nil || len(addresses) != 1 || !private4(addresses[0]) {
		return ""
	}
	return net.JoinHostPort(addresses[0].String(), port)
}
