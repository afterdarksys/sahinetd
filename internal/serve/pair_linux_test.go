//go:build linux

package serve

import (
	"crypto/tls"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

// Review 1 H2: under 600 concurrent TLS exec clients, no child holds a
// socket beyond its own stdin, stdout and stderr: another client's
// socketpair end never leaks into a concurrent fork.
func TestTLSExecSocketpairDoesNotLeak(t *testing.T) {
	certPEM, keyPEM := testCert(t)
	svc := echoSvc("127.0.0.1:0", "echo")
	svc.TLS = true
	svc.CertPEM, svc.KeyPEM = certPEM, keyPEM
	svc.Instances = 4096
	svc.Command = []string{"/bin/sh", "-c", "sleep 0.05; for f in /proc/self/fd/*; do printf \"%s=%s \" ${f##*/} $(readlink $f); done"}
	s := start(t, localFile(svc), nil)
	addr := waitAddr(t, s, "echo").String()
	var mu sync.Mutex
	var leaks []string
	seen := 0
	var wg sync.WaitGroup
	for i := 0; i < 600; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true}) // test-only client against a self-signed test cert
			if err != nil {
				return
			}
			c.SetDeadline(time.Now().Add(10 * time.Second))
			b, _ := io.ReadAll(c)
			c.Close()
			mu.Lock()
			defer mu.Unlock()
			seen++
			for _, f := range strings.Fields(string(b)) {
				fd, target, _ := strings.Cut(f, "=")
				if fd != "0" && fd != "1" && fd != "2" && strings.HasPrefix(target, "socket:") {
					leaks = append(leaks, string(b))
					break
				}
			}
		}()
	}
	wg.Wait()
	if seen < 100 {
		t.Fatalf("only %d children answered", seen)
	}
	if len(leaks) > 0 {
		t.Fatalf("%d of %d children held another socket, e.g. %s", len(leaks), seen, leaks[0])
	}
}
