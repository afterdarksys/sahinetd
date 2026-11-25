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
// daemon owns. Symlinks in the parent path are resolved once, the
// resolved directories are the ones checked, and the caller uses the
// resolved path from then on, so a link swapped after the check (the nonce
// file is rewritten on every grant) redirects nothing. The directory itself
// must not be a link. A missing directory is created mode 0700 where the
// daemon can create it; under sahinit it cannot (the Landlock helper opens
// every read_write and socket path before the start), so /run/sinetd must
// exist first, made at boot by `sinetd setup-dirs` (setupdirs.go, which
// applies the same parentRule and leafRule) or tmpfiles. It does
// not check the files inside: the daemon writes them 0600 (0644 for the pid
// file) by temp file and rename. It does not stop root, or a process
// running as the daemon's uid, which is no child.

// checkStateDir checks, or creates, the directory a daemon state path lives
// in, and returns it with every symlink resolved: callers use that path.
func checkStateDir(dir string) (string, error) {
	if dir == "" || !filepath.IsAbs(dir) {
		return "", errors.New("state_dir")
	}
	dir = filepath.Clean(dir)
	euid := uint32(os.Geteuid())
	parent, err := filepath.EvalSymlinks(filepath.Dir(dir))
	if err != nil {
		return "", fmt.Errorf("state_dir: %w", err)
	}
	for p := parent; ; p = filepath.Dir(p) {
		st, err := lstatDir(p)
		if err != nil {
			return "", err
		}
		if err := parentRule(p, st.Uid, uint32(st.Mode), euid); err != nil {
			return "", err
		}
		if p == "/" || p == "." {
			break
		}
	}
	dir = filepath.Join(parent, filepath.Base(dir))
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return "", fmt.Errorf("state_dir: %w", err)
		}
	}
	st, err := lstatDir(dir)
	if err != nil {
		return "", err
	}
	if err := leafRule(dir, st.Uid, uint32(st.Mode), euid); err != nil {
		return "", err
	}
	return dir, nil
}

// parentRule is the rule for a directory above a state directory: owned
// by root or the daemon (owner), and not group- or other-writable unless
// it is sticky, where no other user can rename or remove what the daemon
// owns. checkStateDir and setup-dirs both apply it.
func parentRule(p string, uid, mode, owner uint32) error {
	if uid != 0 && uid != owner {
		return fmt.Errorf("state_dir: %s is owned by uid %d, not root or %d", p, uid, owner)
	}
	if mode&0o022 != 0 && mode&syscall.S_ISVTX == 0 {
		return fmt.Errorf("state_dir: %s is group- or other-writable (mode %04o) and not sticky", p, mode&0o7777)
	}
	return nil
}

// leafRule is the rule for a state directory itself: owned by the daemon
// (owner) and not group- or other-writable.
func leafRule(p string, uid, mode, owner uint32) error {
	if uid != owner {
		return fmt.Errorf("state_dir: %s is owned by uid %d, not %d", p, uid, owner)
	}
	if mode&0o022 != 0 {
		return fmt.Errorf("state_dir: %s is group- or other-writable (mode %04o)", p, mode&0o7777)
	}
	return nil
}

// stateFile is path in its checked state directory, with that
// directory's symlinks resolved.
func stateFile(path string) (string, error) {
	dir, err := checkStateDir(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, filepath.Base(path)), nil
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
