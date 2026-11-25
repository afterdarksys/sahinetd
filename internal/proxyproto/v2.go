// Package proxyproto writes a PROXY protocol v2 header.
//
// Threats: the header is generated from the connection the daemon accepted.
// This package does not parse a header from the peer, so a client cannot
// supply its own source address. It does not log addresses beyond what the
// caller already has.
package proxyproto

import (
	"encoding/binary"
	"errors"
	"net"
)

// sig is the 12-byte PROXY v2 signature.
var sig = []byte{0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a}

// Header builds a v2 PROXY (not LOCAL) header for a TCP or UDP connection.
func Header(proto string, local, peer net.Addr) ([]byte, error) {
	lip, lport, err := split(local)
	if err != nil {
		return nil, err
	}
	pip, pport, err := split(peer)
	if err != nil {
		return nil, err
	}
	l4 := lip.To4()
	p4 := pip.To4()
	var fam byte
	var raw []byte
	stream := proto == "tcp"
	dgram := proto == "udp"
	if !stream && !dgram {
		return nil, errors.New("bad_proto")
	}
	if l4 != nil && p4 != nil {
		if stream {
			fam = 0x11
		} else {
			fam = 0x12
		}
		raw = make([]byte, 12)
		copy(raw[0:4], p4)
		copy(raw[4:8], l4)
		binary.BigEndian.PutUint16(raw[8:10], pport)
		binary.BigEndian.PutUint16(raw[10:12], lport)
	} else {
		l16 := lip.To16()
		p16 := pip.To16()
		if l16 == nil || p16 == nil {
			return nil, errors.New("bad_addr")
		}
		if stream {
			fam = 0x21
		} else {
			fam = 0x22
		}
		raw = make([]byte, 36)
		copy(raw[0:16], p16)
		copy(raw[16:32], l16)
		binary.BigEndian.PutUint16(raw[32:34], pport)
		binary.BigEndian.PutUint16(raw[34:36], lport)
	}
	out := make([]byte, 0, 16+len(raw))
	out = append(out, sig...)
	out = append(out, 0x21, fam)
	var ln [2]byte
	binary.BigEndian.PutUint16(ln[:], uint16(len(raw)))
	out = append(out, ln[:]...)
	out = append(out, raw...)
	return out, nil
}

func split(a net.Addr) (net.IP, uint16, error) {
	if a == nil {
		return nil, 0, errors.New("bad_addr")
	}
	switch v := a.(type) {
	case *net.TCPAddr:
		if v.IP == nil {
			return nil, 0, errors.New("bad_addr")
		}
		return v.IP, uint16(v.Port), nil
	case *net.UDPAddr:
		if v.IP == nil {
			return nil, 0, errors.New("bad_addr")
		}
		return v.IP, uint16(v.Port), nil
	default:
		host, port, err := net.SplitHostPort(a.String())
		if err != nil {
			return nil, 0, errors.New("bad_addr")
		}
		ip := net.ParseIP(host)
		if ip == nil {
			return nil, 0, errors.New("bad_addr")
		}
		p, err := net.LookupPort("tcp", port)
		if err != nil || p < 0 || p > 65535 {
			return nil, 0, errors.New("bad_addr")
		}
		return ip, uint16(p), nil
	}
}
