package config

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// Threats: a config, cert, or key file that another user owns, or that
// group or other can write, can be swapped for a listener, a command, or a
// certificate. ReadTrusted opens with O_NOFOLLOW, refuses a symlink, and
// refuses that owner and mode. It does not walk parents up to /, so a sticky
// world-writable directory is not itself a failure, and a directory the
// daemon cannot search is not detected by check run as root. It does not
// prove the file stays unchanged after the read. A private key (ReadSecret)
// must be unreadable by other and readable only by the daemon's uid or, for
// a root-owned key, the daemon's own group (key_perm): an exec child running
// as another uid must never read a TLS key. Supplementary groups are not
// counted, so a key readable only through one is refused. ReadOwned lets root read a file
// another uid owns, such as the daemon's pid file, and returns that owner:
// the caller must hold what the file names to the same uid, so the owner
// vouches only for its own processes.

// ReadTrusted reads a regular file the euid or root owns, with no group or
// other write bit. max is the byte cap. A larger file is file_size.
func ReadTrusted(path string, max int64) ([]byte, error) {
	body, err := readChecked(path, max, func(st *unix.Stat_t) error {
		return ownerRule(st.Uid, false)
	})
	return body, err
}

// ReadOwned is ReadTrusted, except that when the caller is root the owner
// may be any uid. It returns the owner, which the caller must check against
// what the file names (review 1 recheck, finding 1).
func ReadOwned(path string, max int64) ([]byte, uint32, error) {
	var owner uint32
	body, err := readChecked(path, max, func(st *unix.Stat_t) error {
		owner = st.Uid
		return ownerRule(st.Uid, true)
	})
	if err != nil {
		return nil, 0, err
	}
	return body, owner, nil
}

// ReadSecret is ReadTrusted for a private key, read as this process's euid
// and egid would read it (see readSecretAs).
func ReadSecret(path string, max int64) ([]byte, error) {
	return readSecretAs(path, max, uint32(os.Geteuid()), uint32(os.Getegid()))
}

// readSecretAs reads a private key that the daemon, running as uid and gid,
// can read and no other uid but root can (recheck R2). Other-read is always
// key_perm. Two layouts pass:
//   - owned by uid, readable by its owner, not group-readable;
//   - owned by root, group-readable, its group gid and not 0, so the daemon
//     reads it through its own group.
//
// Any other owner is config_perm. A layout uid could not read is key_perm,
// so check run as root (as run_as) accepts exactly what the daemon will.
func readSecretAs(path string, max int64, uid, gid uint32) ([]byte, error) {
	return readChecked(path, max, func(st *unix.Stat_t) error {
		m := uint32(st.Mode)
		if m&0o004 != 0 {
			return errors.New("key_perm")
		}
		switch {
		case st.Uid == uid:
			if m&0o040 != 0 || uid != 0 && m&0o400 == 0 {
				return errors.New("key_perm")
			}
		case st.Uid == 0:
			if m&0o040 == 0 || st.Gid != gid || gid == 0 {
				return errors.New("key_perm")
			}
		default:
			return errors.New("config_perm")
		}
		return nil
	})
}

// ownerRule allows root and the euid, and any owner for a root caller when
// anyForRoot is set.
func ownerRule(owner uint32, anyForRoot bool) error {
	uid := uint32(os.Geteuid())
	if owner == 0 || owner == uid || anyForRoot && uid == 0 {
		return nil
	}
	return errors.New("config_perm")
}

// readChecked opens path without following a symlink, requires a regular
// file with no group or other write bit, applies rule to its stat, and reads
// at most max bytes.
func readChecked(path string, max int64, rule func(*unix.Stat_t) error) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.EMLINK) {
			return nil, errors.New("config_symlink")
		}
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, errors.New("config_perm")
	}
	if st.Mode&0o022 != 0 {
		return nil, errors.New("config_perm")
	}
	if err := rule(&st); err != nil {
		return nil, err
	}
	body, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > max {
		return nil, errors.New("file_size")
	}
	return body, nil
}
