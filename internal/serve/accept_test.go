package serve

import (
	"errors"
	"net"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// flakyListener fails Accept with EMFILE n times, then reports closed.
type flakyListener struct {
	net.Listener
	n     int32
	calls atomic.Int32
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if l.calls.Add(1) <= l.n {
		return nil, &net.OpError{Op: "accept", Err: os.NewSyscallError("accept", syscall.EMFILE)}
	}
	return nil, net.ErrClosed
}

// Review 1 M3: an EMFILE does not end the grant loop; it backs off and
// accepts again until the listener closes.
func TestGrantLoopSurvivesEMFILE(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	fl := &flakyListener{Listener: ln, n: 3}
	s := &Server{grantSlots: make(chan struct{}, 1)}
	done := make(chan struct{})
	go func() { s.acceptGrant(fl); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("grant loop hung")
	}
	if got := fl.calls.Load(); got != 4 {
		t.Fatalf("accept called %d times, want 4 (three EMFILE, then closed)", got)
	}
}

// Review 1 M3, recheck R4: the metrics listener serves at most cap
// connections at once; one over the cap waits, unanswered, until a slot
// frees, and is then served; Close ends an Accept waiting for a slot.
func TestCapListener(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := newCapListener(inner, 2)
	accepted := make(chan net.Conn, 4)
	loop := make(chan error, 1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				loop <- err
				return
			}
			accepted <- c
		}
	}()
	var clients []net.Conn
	for i := 0; i < 3; i++ {
		c, err := net.Dial("tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		clients = append(clients, c)
	}
	held := []net.Conn{<-accepted, <-accepted}
	select {
	case c := <-accepted:
		t.Fatalf("a third connection was accepted over the cap: %v", c.RemoteAddr())
	case <-time.After(300 * time.Millisecond):
	}
	clients[2].SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := clients[2].Read(make([]byte, 1)); !isTimeout(err) {
		t.Fatalf("the waiting connection was closed: %v", err)
	}
	held[0].Close()
	var third net.Conn
	select {
	case third = <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("the waiting connection was not accepted when a slot freed")
	}
	if third.RemoteAddr().String() != clients[2].LocalAddr().String() {
		t.Fatalf("accepted %v, want the waiting %v", third.RemoteAddr(), clients[2].LocalAddr())
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-loop:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("accept after close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not end an Accept waiting for a slot")
	}
	held[1].Close()
	third.Close()
}
