package serve

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"syscall"
)

// Threats: sahinit hands the readiness pipe without close-on-exec, and
// local services start serving before readiness is written, so the fd is
// made close-on-exec when the process starts: no exec child inherits it.
func init() {
	if fd, err := strconv.Atoi(os.Getenv("SAHINIT_READY_FD")); err == nil && fd > 2 {
		syscall.CloseOnExec(fd)
	}
}

// readyFile stays reachable so the garbage collector does not close the
// sahinit readiness pipe. The fd is not closed after a successful write.
var readyFile *os.File

func notifyReady() error {
	v := os.Getenv("SAHINIT_READY_FD")
	if v == "" {
		return nil
	}
	fd, err := strconv.Atoi(v)
	if err != nil || fd < 0 {
		return errors.New("ready")
	}
	f := os.NewFile(uintptr(fd), "sahinit-ready")
	readyFile = f
	if _, err := f.Write([]byte{0x01}); err != nil {
		cerr := f.Close()
		readyFile = nil
		if cerr != nil && !ignorableClose(cerr) {
			return fmt.Errorf("ready: %w", cerr)
		}
		return fmt.Errorf("ready: %w", err)
	}
	return nil
}
