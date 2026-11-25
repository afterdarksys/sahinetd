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
// world-writable directory is not itself a failure. It does not prove the
// file stays unchanged after the read.

// ReadTrusted reads a regular file the euid or root owns, with no group or
// other write bit. max is the byte cap. A larger file is file_size.
func ReadTrusted(path string, max int64) ([]byte, error) {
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
	uid := uint32(os.Geteuid())
	if st.Uid != 0 && st.Uid != uid {
		return nil, errors.New("config_perm")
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
