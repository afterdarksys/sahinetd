package serve

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/afterdarksys/sinetd/internal/config"
	"golang.org/x/sys/unix"
)

// Threats: `sinetd setup-dirs` runs as root at boot and creates the state
// directories the sandboxed daemon cannot (/run is a tmpfs, and the
// daemon's Landlock domain has no write access to /run). A path it walks
// could hold a symlink or a directory planted by another user, and root
// following it would create or chown a directory wherever the link points.
// So it never follows a link and never acts by path: from "/" it opens each
// component with openat(O_NOFOLLOW|O_DIRECTORY) relative to the directory
// before it, creates a missing one with mkdirat in that directory, and sets
// owner and mode with fchown and fchmod on the opened fd. Every directory is
// checked with checkStateDir's own rules (parentRule above a state
// directory, leafRule for one, with the run_as uid as the daemon), so once
// it succeeds the daemon's start-time check passes as run_as. An existing
// directory that breaks a rule, a link, or anything that is not a directory
// is refused with what is wrong; it is never changed. It is stricter than
// checkStateDir in one way: a symlink anywhere in the path is refused, where
// the daemon resolves links above the state directory. It does not stop
// root, and it trusts the config file, which config.Load already requires
// to be root's and not writable by others.

const dirOpenFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

// stateDir is one directory setup-dirs makes for the daemon.
type stateDir struct {
	path string
	mode uint32
}

// stateDirs lists the state directories the daemon will check at start
// for f (Start and Run): the directories of the grant socket and the nonce
// file (fleet), of the pid file, of a Unix metrics socket, and
// upstream_root when the file uses it (a local proxy with a Unix upstream,
// or upstream_root named in a fleet file). Each is mode 0700, or 0711 when
// upstream_root lies at or beneath it, so an upstream server's uid can
// reach its socket's directory.
func stateDirs(f *config.File) []stateDir {
	set := map[string]bool{}
	if f.Source == "fleet" {
		set[filepath.Dir(f.GrantSocket)] = true
		set[filepath.Dir(f.NonceFile)] = true
	}
	if f.PIDFile != "" {
		set[filepath.Dir(f.PIDFile)] = true
	}
	if f.MetricsNet == "unix" {
		set[filepath.Dir(filepath.Clean(f.MetricsAddr))] = true
	}
	upstreams := (f.Source == "fleet" && f.UpstreamRootSet) || (f.Source == "local" && f.UnixUpstream)
	if upstreams {
		set[f.UpstreamRoot] = true
	}
	var out []stateDir
	for p := range set {
		mode := uint32(0o700)
		if upstreams && (p == f.UpstreamRoot || strings.HasPrefix(f.UpstreamRoot, p+"/")) {
			mode = 0o711
		}
		out = append(out, stateDir{path: p, mode: mode})
	}
	// Shallow first, so a state directory beneath another is made after it.
	sort.Slice(out, func(i, j int) bool {
		di, dj := strings.Count(out[i].path, "/"), strings.Count(out[j].path, "/")
		if di != dj {
			return di < dj
		}
		return out[i].path < out[j].path
	})
	return out
}

// SetupDirs creates f's state directories owned by run_as, or with apply
// false only reports what it would do. It writes one line per step to out
// ("create", "ok" or "refuse"), then the systemd-tmpfiles lines for the
// same layout. A missing parent of a state directory is created root's,
// mode 0755, under a chain that passes parentRule. Errors: run_as_required
// (no run_as), root_refused (run_as uid or gid 0), state_dir (a refusal),
// root_required (apply as a user other than root).
func SetupDirs(f *config.File, apply bool, out io.Writer) error {
	_, err := PlanDirs(f, apply, out)
	return err
}

// DirStep is one line SetupDirs prints, as data: Action "create" (Path,
// UID, GID, Mode), "ok" (Path) or "refuse" (Message, the reason).
type DirStep struct {
	Action   string
	Path     string
	UID, GID int
	Mode     uint32
	Message  string
}

// DirPlan is what SetupDirs did or would do: its steps and the
// systemd-tmpfiles lines, the same content as its text.
type DirPlan struct {
	Steps    []DirStep
	Tmpfiles []string
}

// PlanDirs is SetupDirs, returning the steps and tmpfiles lines it wrote
// to out as a DirPlan.
func PlanDirs(f *config.File, apply bool, out io.Writer) (DirPlan, error) {
	plan := DirPlan{Steps: []DirStep{}, Tmpfiles: []string{}}
	err := setupDirs(f, apply, out, &plan)
	return plan, err
}

func setupDirs(f *config.File, apply bool, out io.Writer, plan *DirPlan) error {
	if f == nil {
		return errors.New("bad_config")
	}
	if !f.RunAs {
		return errors.New("run_as_required: [daemon] run_as names the owner of the state directories")
	}
	if f.RunUID == 0 || f.RunGID == 0 {
		return errors.New("root_refused: run_as must not be uid or gid 0")
	}
	if apply && os.Geteuid() != 0 {
		// Show what is needed, change nothing.
		if err := setupDirs(f, false, out, plan); err != nil {
			return err
		}
		return errors.New("root_required: setup-dirs creates and chowns directories as root")
	}
	dirs := stateDirs(f)
	leaves := map[string]uint32{}
	for _, d := range dirs {
		leaves[d.path] = d.mode
	}
	w := &setupWalk{apply: apply, out: out, uid: f.RunUID, gid: f.RunGID, leaves: leaves, said: map[string]bool{}, plan: plan}
	var firstErr error
	for _, d := range dirs {
		if err := w.walk(d.path); err != nil {
			msg := strings.TrimPrefix(err.Error(), "state_dir: ")
			fmt.Fprintf(out, "refuse %s\n", msg)
			plan.Steps = append(plan.Steps, DirStep{Action: "refuse", Message: msg})
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	fmt.Fprintln(out, "# systemd-tmpfiles equivalent:")
	for _, d := range dirs {
		line := fmt.Sprintf("d %s %04o %d %d -", d.path, d.mode, f.RunUID, f.RunGID)
		fmt.Fprintln(out, line)
		plan.Tmpfiles = append(plan.Tmpfiles, line)
	}
	return firstErr
}

type setupWalk struct {
	apply    bool
	out      io.Writer
	uid, gid int
	leaves   map[string]uint32
	said     map[string]bool
	plan     *DirPlan
}

// create and ok print a step once per path and record it in the plan.
func (w *setupWalk) create(p string, owner, group int, mode uint32) {
	if w.said[p] {
		return
	}
	w.said[p] = true
	fmt.Fprintf(w.out, "create %s %d:%d %04o\n", p, owner, group, mode)
	if w.plan != nil {
		w.plan.Steps = append(w.plan.Steps, DirStep{Action: "create", Path: p, UID: owner, GID: group, Mode: mode})
	}
}

func (w *setupWalk) ok(p string) {
	if w.said[p] {
		return
	}
	w.said[p] = true
	fmt.Fprintf(w.out, "ok %s\n", p)
	if w.plan != nil {
		w.plan.Steps = append(w.plan.Steps, DirStep{Action: "ok", Path: p})
	}
}

// walk opens path from "/" one component at a time without following a
// link, checking each directory, and creating what is missing when apply.
func (w *setupWalk) walk(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return fmt.Errorf("state_dir: %s is not an absolute clean path below /", path)
	}
	fd, err := unix.Open("/", dirOpenFlags, 0)
	if err != nil {
		return fmt.Errorf("state_dir: /: %w", err)
	}
	defer func() { unix.Close(fd) }()
	if err := w.check(fd, "/"); err != nil {
		return err
	}
	names := strings.Split(path[1:], "/")
	for i, name := range names {
		p := "/" + strings.Join(names[:i+1], "/")
		owner, group, mode := w.wants(p)
		nfd, err := unix.Openat(fd, name, dirOpenFlags, 0)
		if errors.Is(err, unix.ENOENT) {
			if !w.apply {
				// It and everything below it would be made.
				for j := i; j < len(names); j++ {
					q := "/" + strings.Join(names[:j+1], "/")
					o, g, m := w.wants(q)
					w.create(q, o, g, m)
				}
				return nil
			}
			nfd, err = w.mkdir(fd, name, p, owner, group, mode)
		}
		if err != nil {
			return w.openErr(fd, name, p, err)
		}
		unix.Close(fd)
		fd = nfd
		if err := w.check(fd, p); err != nil {
			return err
		}
	}
	w.ok(path)
	return nil
}

// wants is the owner, group and mode p is made with: run_as and its mode
// for a state directory, root and 0755 for a parent.
func (w *setupWalk) wants(p string) (int, int, uint32) {
	if mode, leaf := w.leaves[p]; leaf {
		return w.uid, w.gid, mode
	}
	return 0, 0, 0o755
}

// mkdir makes name in the directory dfd, opens it without following a
// link, and sets its owner and mode on that fd. A directory another
// process made first (EEXIST) is opened and checked like any existing one.
func (w *setupWalk) mkdir(dfd int, name, p string, owner, group int, mode uint32) (int, error) {
	err := unix.Mkdirat(dfd, name, 0o700)
	made := err == nil
	if err != nil && !errors.Is(err, unix.EEXIST) {
		return -1, fmt.Errorf("state_dir: mkdir %s: %w", p, err)
	}
	fd, err := unix.Openat(dfd, name, dirOpenFlags, 0)
	if err != nil || !made {
		return fd, err
	}
	if err := unix.Fchown(fd, owner, group); err != nil {
		unix.Close(fd)
		return -1, fmt.Errorf("state_dir: chown %s: %w", p, err)
	}
	if err := unix.Fchmod(fd, mode); err != nil {
		unix.Close(fd)
		return -1, fmt.Errorf("state_dir: chmod %s: %w", p, err)
	}
	w.create(p, owner, group, mode)
	return fd, nil
}

// openErr says why name in dfd could not be opened as a directory.
func (w *setupWalk) openErr(dfd int, name, p string, err error) error {
	if strings.HasPrefix(err.Error(), "state_dir:") {
		return err
	}
	var st unix.Stat_t
	if serr := unix.Fstatat(dfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); serr == nil {
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFLNK:
			return fmt.Errorf("state_dir: %s is a symlink", p)
		case unix.S_IFDIR:
		default:
			return fmt.Errorf("state_dir: %s is not a directory", p)
		}
	}
	return fmt.Errorf("state_dir: open %s: %w", p, err)
}

// check applies leafRule to a state directory and parentRule to any other
// directory on the way, with run_as as the daemon.
func (w *setupWalk) check(fd int, p string) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("state_dir: stat %s: %w", p, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("state_dir: %s is not a directory", p)
	}
	if want, leaf := w.leaves[p]; leaf {
		if err := leafRule(p, st.Uid, uint32(st.Mode), uint32(w.uid)); err != nil {
			return err
		}
		// At or above upstream_root other uids must traverse (0711). An
		// existing directory is never changed, so a narrower one is refused.
		if x := want & 0o011; uint32(st.Mode)&x != x {
			return fmt.Errorf("state_dir: %s is mode %04o, but upstream sockets beneath it need %04o so their servers can reach them; it is left as it is", p, uint32(st.Mode)&0o7777, want)
		}
		return nil
	}
	return parentRule(p, st.Uid, uint32(st.Mode), uint32(w.uid))
}
