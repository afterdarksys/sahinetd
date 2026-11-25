package serve

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/afterdarksys/sinetd/internal/config"
	"golang.org/x/sys/unix"
)

// Threats: `sinetd reset-state` is root's break-glass for a lease state
// file that refuses every lease (a sequence high-water mark the control
// plane can no longer exceed, for instance after its clock was set far
// ahead and back). Root removing a file by a path that a symlink or a
// directory planted by another user redirects would delete something
// else, so, as setup-dirs does, it walks from "/" by fd with O_NOFOLLOW,
// checks every directory with the daemon's own rules (parentRule, then
// leafRule for the state directory, with run_as as the daemon), and
// removes only a regular file at the configured nonce_file, relative to
// the directory fd. A link, a non-directory on the way, a directory that
// breaks a rule, or anything but a regular file at the end is refused with
// what is wrong, and nothing is changed. It does not stop a running
// daemon, which keeps its state in memory and writes it again on the next
// lease: stop the daemon first. The next start is cold (lease_state_cold
// until start + 300 s), which still refuses every lease an earlier
// instance could have applied.

// ResetState removes f's lease state file (nonce_file). An absent file is
// reported and is not an error. Errors: source_local, run_as_required,
// root_refused, root_required, state_dir.
func ResetState(f *config.File, out io.Writer) error {
	if f == nil {
		return errors.New("bad_config")
	}
	if f.Source != "fleet" {
		return errors.New("source_local: only a fleet daemon has a lease state file")
	}
	if !f.RunAs {
		return errors.New("run_as_required: [daemon] run_as names the owner of the state directory")
	}
	if f.RunUID == 0 || f.RunGID == 0 {
		return errors.New("root_refused: run_as must not be uid or gid 0")
	}
	if os.Geteuid() != 0 {
		return errors.New("root_required: reset-state removes the daemon's state file as root")
	}
	path := f.NonceFile
	dir, base := filepath.Dir(path), filepath.Base(path)
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || dir == "/" {
		return fmt.Errorf("state_dir: %s is not an absolute clean path below a state directory", path)
	}
	w := &setupWalk{out: io.Discard, uid: f.RunUID, gid: f.RunGID, leaves: map[string]uint32{dir: 0o700}, said: map[string]bool{}}
	fd, err := w.openNoCreate(dir)
	if errors.Is(err, unix.ENOENT) {
		fmt.Fprintf(out, "absent %s\n", path)
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstatat(fd, base, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			fmt.Fprintf(out, "absent %s\n", path)
			return nil
		}
		return fmt.Errorf("state_dir: stat %s: %w", path, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("state_dir: %s is not a regular file; it is left as it is", path)
	}
	if err := unix.Unlinkat(fd, base, 0); err != nil {
		return fmt.Errorf("state_dir: remove %s: %w", path, err)
	}
	if err := unix.Fsync(fd); err != nil {
		return fmt.Errorf("state_dir: sync %s: %w", dir, err)
	}
	fmt.Fprintf(out, "removed %s\n", path)
	return nil
}

// openNoCreate opens path from "/" one component at a time without
// following a link, checking each directory as walk does, and creates
// nothing. A missing component is returned as unix.ENOENT.
func (w *setupWalk) openNoCreate(path string) (int, error) {
	fd, err := unix.Open("/", dirOpenFlags, 0)
	if err != nil {
		return -1, fmt.Errorf("state_dir: /: %w", err)
	}
	if err := w.check(fd, "/"); err != nil {
		unix.Close(fd)
		return -1, err
	}
	names := strings.Split(path[1:], "/")
	for i, name := range names {
		p := "/" + strings.Join(names[:i+1], "/")
		nfd, err := unix.Openat(fd, name, dirOpenFlags, 0)
		if errors.Is(err, unix.ENOENT) {
			unix.Close(fd)
			return -1, unix.ENOENT
		}
		if err != nil {
			err = w.openErr(fd, name, p, err)
			unix.Close(fd)
			return -1, err
		}
		unix.Close(fd)
		fd = nfd
		if err := w.check(fd, p); err != nil {
			unix.Close(fd)
			return -1, err
		}
	}
	return fd, nil
}
