package proxyproto_test

import (
	"net"
	"testing"

	"github.com/afterdarksys/sinetd/internal/proxyproto"
)

func TestHeaderIPv4TCP(t *testing.T) {
	local := &net.TCPAddr{IP: net.ParseIP("10.0.0.2"), Port: 80}
	peer := &net.TCPAddr{IP: net.ParseIP("10.0.0.1"), Port: 12345}
	h, err := proxyproto.Header("tcp", local, peer)
	if err != nil {
		t.Fatal(err)
	}
	if len(h) != 28 {
		t.Fatalf("len %d", len(h))
	}
	sig := []byte{0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a}
	for i, b := range sig {
		if h[i] != b {
			t.Fatalf("sig[%d]=%#x", i, h[i])
		}
	}
	if h[12] != 0x21 || h[13] != 0x11 {
		t.Fatalf("ver/fam %#x %#x", h[12], h[13])
	}
	if h[16] != 10 || h[17] != 0 || h[18] != 0 || h[19] != 1 {
		t.Fatalf("src %v", h[16:20])
	}
	if h[20] != 10 || h[21] != 0 || h[22] != 0 || h[23] != 2 {
		t.Fatalf("dst %v", h[20:24])
	}
	if h[24] != 0x30 || h[25] != 0x39 {
		t.Fatalf("src port %v", h[24:26])
	}
	if h[26] != 0 || h[27] != 80 {
		t.Fatalf("dst port %v", h[26:28])
	}
}

func TestHeaderUnix(t *testing.T) {
	_, err := proxyproto.Header("tcp", &net.UnixAddr{Name: "/tmp/x", Net: "unix"}, &net.UnixAddr{Name: "/tmp/y", Net: "unix"})
	if err == nil || err.Error() != "bad_addr" {
		t.Fatal(err)
	}
}
