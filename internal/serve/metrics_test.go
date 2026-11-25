package serve

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"syscall"
	"testing"
	"time"
)

// metricsFixture starts a local server with metrics on a Unix socket and
// metricsTimeout shortened to d.
func metricsFixture(t *testing.T, d time.Duration) string {
	t.Helper()
	old := metricsTimeout
	metricsTimeout = d
	t.Cleanup(func() { metricsTimeout = old })
	sock := shortSock(t, "metrics")
	f := localFile()
	f.MetricsNet, f.MetricsAddr = "unix", sock
	s := &Server{File: f, Log: slog.New(slog.DiscardHandler)}
	t.Cleanup(s.Close)
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	return sock
}

func scrape(sock string, timeout time.Duration) (*http.Response, string, error) {
	c := &http.Client{Timeout: timeout, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		},
	}}
	resp, err := c.Get("http://metrics/metrics")
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp, string(b), err
}

// Recheck R4: 16 idle connections hold every slot. A scraper's request
// waits rather than being closed (the cap, N6), is answered once the idle
// connections time out (ReadTimeout), and the server has closed each idle
// connection by then.
func TestMetricsScraperOutlastsIdleHolders(t *testing.T) {
	sock := metricsFixture(t, 700*time.Millisecond)
	var idle []net.Conn
	for i := 0; i < metricsConns; i++ {
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		idle = append(idle, c)
	}
	time.Sleep(100 * time.Millisecond)
	if _, _, err := scrape(sock, 300*time.Millisecond); err == nil {
		t.Fatal("a 17th connection was served while 16 held every slot")
	}
	begin := time.Now()
	resp, body, err := scrape(sock, 5*time.Second)
	if err != nil {
		t.Fatalf("scraper locked out: %v", err)
	}
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "sinetd_") {
		t.Fatalf("scrape: %d %q", resp.StatusCode, body)
	}
	if waited := time.Since(begin); waited > 3*time.Second {
		t.Fatalf("scraper waited %v", waited)
	}
	for i, c := range idle {
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Read(make([]byte, 1)); isTimeout(err) {
			t.Fatalf("idle connection %d still open", i)
		}
	}
}

// Recheck R4: one request per connection (keep-alives off), a header over
// MaxHeaderBytes is refused (N6c), and the write side is bounded.
func TestMetricsServerLimits(t *testing.T) {
	sock := metricsFixture(t, 2*time.Second)
	resp, _, err := scrape(sock, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !resp.Close {
		t.Fatal("the metrics server keeps connections alive")
	}

	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	big := "GET /metrics HTTP/1.1\r\nHost: m\r\nX-Pad: " + strings.Repeat("a", 32<<10) + "\r\n\r\n"
	// The server may answer 431 and close before reading all of it.
	if _, err := io.WriteString(c, big); err != nil && !errors.Is(err, syscall.EPIPE) && !errors.Is(err, syscall.ECONNRESET) {
		t.Fatal(err)
	}
	r, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("32 KiB header: %d", r.StatusCode)
	}

	srv := metricsServer(http.NotFoundHandler())
	if srv.ReadTimeout != metricsTimeout || srv.WriteTimeout != metricsTimeout || srv.MaxHeaderBytes != 8<<10 {
		t.Fatalf("read %v write %v header %d", srv.ReadTimeout, srv.WriteTimeout, srv.MaxHeaderBytes)
	}
}

// Recheck 2, item 3: with the production limits, 96 connections that
// trickle header bytes and never finish delay a scrape by about a second
// (64 slots, 1 s each), not the 30 s the earlier 16 slots and 5 s took.
func TestMetricsTricklersDelayLittle(t *testing.T) {
	sock := metricsFixture(t, metricsTimeout)
	stop := make(chan struct{})
	defer close(stop)
	for i := 0; i < 96; i++ {
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		go func(c net.Conn) {
			for _, b := range []byte("GET /metrics HTTP/1.1\r\nX-Slow: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") {
				select {
				case <-stop:
					return
				case <-time.After(100 * time.Millisecond):
				}
				if _, err := c.Write([]byte{b}); err != nil {
					return
				}
			}
		}(c)
	}
	time.Sleep(100 * time.Millisecond)
	begin := time.Now()
	if _, _, err := scrape(sock, 10*time.Second); err != nil {
		t.Fatalf("scrape behind 96 tricklers: %v", err)
	}
	if waited := time.Since(begin); waited > 3*time.Second {
		t.Fatalf("scrape behind 96 tricklers waited %v", waited)
	}
}
