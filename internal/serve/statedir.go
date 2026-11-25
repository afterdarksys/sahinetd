package serve

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// Threats: the grant socket, the nonce file, the pid file and the metrics
// socket live in directories the daemon owns. A process that could write
// such a directory could rename the grant socket and bind its own, relay or
// withhold grants and forge receipts, or replace the nonce file and replay
// leases. Exec children never run as the daemon's uid or gid or as root
// (DropRule), and their groups are cleared, so a child can write one of
// these directories only through a group or other write bit, or by
// replacing the directory through a writable parent. checkStateDir
// refuses both (state_dir): the directory must be the daemon's own, a real
// directory, with no group or other write, and every parent up to / must
// be owned by root or the daemon with no group or other write unless it is
// sticky (as /tmp is), where no other user can rename or remove what the
// daemon owns. A missing directory is created mode 0700, its parent
// already checked. It does not check the files inside: the daemon writes
// them 0600 (0644 for the pid file) by temp file and rename. It does not
// stop root, or a process running as the daemon's uid, which is no child.

// checkStateDir checks, or creates, the directory a daemon state path lives in.
func checkStateDir(dir string) error {
	if dir == "" || !filepath.IsAbs(dir) {
		return errors.New("state_dir")
	}
	dir = filepath.Clean(dir)
	euid := uint32(os.Geteuid())
	parent, err := filepath.EvalSymlinks(filepath.Dir(dir))
	if err != nil {
		return fmt.Errorf("state_dir: %w", err)
	}
	for p := parent; ; p = filepath.Dir(p) {
		st, err := lstatDir(p)
		if err != nil {
			return err
		}
		if st.Uid != 0 && st.Uid != euid {
			return fmt.Errorf("state_dir: %s owner", p)
		}
		if st.Mode&0o022 != 0 && st.Mode&syscall.S_ISVTX == 0 {
			return fmt.Errorf("state_dir: %s writable", p)
		}
		if p == "/" || p == "." {
			break
		}
	}
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("state_dir: %w", err)
		}
	}
	st, err := lstatDir(dir)
	if err != nil {
		return err
	}
	if st.Uid != euid || st.Mode&0o022 != 0 {
		return fmt.Errorf("state_dir: %s owner or mode", dir)
	}
	return nil
}

// lstatDir stats p without following a final symlink and requires a directory.
func lstatDir(p string) (*syscall.Stat_t, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, fmt.Errorf("state_dir: %w", err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.IsDir() {
		return nil, fmt.Errorf("state_dir: %s not a directory", p)
	}
	return st, nil
}
