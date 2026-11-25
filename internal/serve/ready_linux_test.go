//go:build linux

package serve

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Review 1 L6: sahinit's readiness fd, inherited without close-on-exec,
// never reaches an exec child. The check runs in a fresh process, where
// init sees SAHINIT_READY_FD as sahinit sets it.
func TestReadyFDNotInherited(t *testing.T) {
	if os.Getenv("SIN_READY_CHILD") == "1" {
		svc := echoSvc("127.0.0.1:0", "echo")
		svc.Command = []string{"/bin/sh", "-c", "for f in /proc/self/fd/*; do printf \"%s=%s \" ${f##*/} $(readlink $f); done"}
		s := start(t, localFile(svc), nil)
		fmt.Print("FDS ", dialExchange(t, "tcp", waitAddr(t, s, "echo").String(), ""))
		return
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestReadyFDNotInherited$", "-test.count=1")
	cmd.ExtraFiles = []*os.File{w} // fd 3 in the child, without close-on-exec
	cmd.Env = append(os.Environ(), "SIN_READY_CHILD=1", "SAHINIT_READY_FD=3")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	_, fds, ok := strings.Cut(string(out), "FDS ")
	if !ok {
		t.Fatalf("no fd list:\n%s", out)
	}
	for _, f := range strings.Fields(fds) {
		if n, target, _ := strings.Cut(f, "="); n != "0" && n != "1" && n != "2" && strings.HasPrefix(target, "pipe:") {
			t.Fatalf("the ready fd reached the exec child: %s", fds)
		}
	}
}
