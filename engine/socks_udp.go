package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

// Fragment reassembly is optional in RFC 1928. Drop all nonzero FRAG values.
func parseUDP(b []byte) (string, []byte, []byte, error) {
	if len(b) < 4 || b[0] != 0 || b[1] != 0 || b[2] != 0 {
		return "", nil, nil, fmt.Errorf("invalid or fragmented UDP packet")
	}
	pos := 4
	var host string
	switch b[3] {
	case 1:
		if len(b) < pos+4 {
			return "", nil, nil, io.ErrUnexpectedEOF
		}
		host = net.IP(b[pos : pos+4]).String()
		pos += 4
	case 4:
		if len(b) < pos+16 {
			return "", nil, nil, io.ErrUnexpectedEOF
		}
		host = net.IP(b[pos : pos+16]).String()
		pos += 16
	case 3:
		if len(b) <= pos || b[pos] == 0 {
			return "", nil, nil, io.ErrUnexpectedEOF
		}
		n := int(b[pos])
		pos++
		if len(b) < pos+n {
			return "", nil, nil, io.ErrUnexpectedEOF
		}
		host = string(b[pos : pos+n])
		pos += n
	default:
		return "", nil, nil, fmt.Errorf("unsupported UDP address type")
	}
	if len(b) < pos+2 {
		return "", nil, nil, io.ErrUnexpectedEOF
	}
	port := binary.BigEndian.Uint16(b[pos : pos+2])
	pos += 2
	if port == 0 {
		return "", nil, nil, fmt.Errorf("invalid UDP destination port")
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port))), b[3:pos], b[pos:], nil
}
func socksBound(addr *net.UDPAddr) []byte {
	ip := addr.IP.To4()
	atyp := byte(1)
	if ip == nil {
		ip = addr.IP.To16()
		atyp = 4
	}
	b := append([]byte{5, 0, 0, atyp}, ip...)
	return binary.BigEndian.AppendUint16(b, uint16(addr.Port))
}

type udpFlow struct {
	conn   net.Conn
	header []byte
}
type udpAssociation struct {
	service *service
	relay   *net.UDPConn
	peer    netip.Addr
	client  *net.UDPAddr
	port    int
	ctx     context.Context
	cancel  context.CancelFunc
	mu      sync.Mutex
	flows   map[string]*udpFlow
	closed  bool
}

func (s *service) udpAssociate(control net.Conn, host string, port int) {
	peer, ok := control.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return
	}
	// Associate only with the TCP client's IP, never a client-supplied third party.
	if ip, e := netip.ParseAddr(host); e == nil && !ip.IsUnspecified() && ip.Unmap() != peer.AddrPort().Addr().Unmap() {
		control.Write([]byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	local := control.LocalAddr().(*net.TCPAddr)
	network := "udp4"
	if local.IP.To4() == nil {
		network = "udp6"
	}
	relay, e := net.ListenUDP(network, &net.UDPAddr{IP: local.IP, Zone: local.Zone})
	if e != nil {
		control.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		logf("SOCKS UDP listen: %v", e)
		return
	}
	if !s.trackKind(relay, "socks") {
		return
	}
	defer s.untrack(relay)
	ctx, cancel := context.WithCancel(context.Background())
	a := &udpAssociation{service: s, relay: relay, peer: peer.AddrPort().Addr().Unmap(), port: port, ctx: ctx, cancel: cancel, flows: make(map[string]*udpFlow)}
	defer a.close()
	if _, e = control.Write(socksBound(relay.LocalAddr().(*net.UDPAddr))); e != nil {
		return
	}
	control.SetDeadline(time.Time{})
	done := make(chan struct{})
	go func() { defer close(done); a.serve(); control.Close() }()
	logf("SOCKS UDP association started for %s", peer.IP)
	io.Copy(io.Discard, control)
	a.close()
	<-done
	logf("SOCKS UDP association closed")
}
func (a *udpAssociation) close() {
	a.cancel()
	a.relay.Close()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.closed = true
	for key, f := range a.flows {
		f.conn.Close()
		delete(a.flows, key)
	}
}
func (a *udpAssociation) serve() {
	pooled := udpBuffers.Get().(*[]byte)
	defer udpBuffers.Put(pooled)
	b := *pooled
	for {
		n, src, e := a.relay.ReadFromUDP(b)
		if e != nil {
			return
		}
		if src.AddrPort().Addr().Unmap() != a.peer {
			continue
		}
		address, header, payload, e := parseUDP(b[:n])
		if e != nil {
			continue
		}
		a.mu.Lock()
		if a.closed {
			a.mu.Unlock()
			return
		}
		if a.client == nil {
			if a.port != 0 && a.port != src.Port {
				a.mu.Unlock()
				continue
			}
			copy := *src
			a.client = &copy
		}
		allowed := src.Port == a.client.Port
		f := a.flows[address]
		full := len(a.flows) >= 128
		a.mu.Unlock()
		if !allowed {
			continue
		}
		if f == nil {
			if full {
				continue
			}
			ctx, cancel := context.WithTimeout(a.ctx, 15*time.Second)
			out, e := a.service.dialContext(ctx, "udp", address)
			cancel()
			if e != nil {
				logf("SOCKS UDP connect: %v", e)
				continue
			}
			if !a.service.trackKind(out, "socks") {
				continue
			}
			f = &udpFlow{conn: out, header: append([]byte(nil), header...)}
			a.mu.Lock()
			if a.closed {
				a.mu.Unlock()
				a.service.untrack(out)
				return
			}
			if remote, ok := out.RemoteAddr().(*net.UDPAddr); ok {
				f.header = append([]byte(nil), socksBound(remote)[3:]...)
			}
			a.flows[address] = f
			a.mu.Unlock()
			go a.responses(address, f)
		}
		if _, e = f.conn.Write(payload); e != nil {
			logf("SOCKS UDP send: %v", e)
			f.conn.Close()
		}
	}
}
func (a *udpAssociation) responses(address string, f *udpFlow) {
	defer a.service.untrack(f.conn)
	defer func() {
		a.mu.Lock()
		if a.flows[address] == f {
			delete(a.flows, address)
		}
		a.mu.Unlock()
	}()
	pooled := udpBuffers.Get().(*[]byte)
	defer udpBuffers.Put(pooled)
	b := *pooled
	packet := make([]byte, 0, 65535)
	for {
		f.conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		n, e := f.conn.Read(b)
		if e != nil {
			return
		}
		a.mu.Lock()
		client := a.client
		closed := a.closed
		a.mu.Unlock()
		if closed || client == nil {
			return
		}
		packet = append(packet[:0], 0, 0, 0)
		packet = append(packet, f.header...)
		packet = append(packet, b[:n]...)
		if _, e = a.relay.WriteToUDP(packet, client); e != nil {
			return
		}
	}
}
