// Command sinetd is the SAH inetd. It checks a config, runs the daemon,
// reloads it, reports one allow-list decision, creates the daemon's state
// directories, or removes its lease state file.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/afterdarksys/sinetd/internal/config"
	"github.com/afterdarksys/sinetd/internal/policy"
	"github.com/afterdarksys/sinetd/internal/serve"
)

const defaultConfig = "/etc/sinetd/sinetd.toml"

var (
	stdout io.Writer = os.Stdout
	stderr io.Writer = os.Stderr
)

func main() {
	// The exec helper: every exec child passes through it on Linux.
	serve.ChildMain(os.Args[1:])
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		usage()
		return 2
	}
	switch args[0] {
	case "check":
		return cmdCheck(args[1:])
	case "run":
		return cmdRun(args[1:])
	case "reload":
		return cmdReload(args[1:])
	case "debug":
		return cmdDebug(args[1:])
	case "setup-dirs":
		return cmdSetupDirs(args[1:])
	case "reset-state":
		return cmdResetState(args[1:])
	default:
		usage()
		return 2
	}
}

func usage() {
	fmt.Fprintln(stderr, "usage: sinetd check|run|reload|debug|setup-dirs|reset-state [--config path]")
}

func fail(err error) int {
	fmt.Fprintln(stderr, serve.Code(err))
	return 1
}

func newSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func cmdCheck(args []string) int {
	fs := newSet("check")
	cfg := fs.String("config", defaultConfig, "config path")
	if err := fs.Parse(args); err != nil {
		usage()
		return 2
	}
	if fs.NArg() != 0 {
		usage()
		return 2
	}
	if _, err := config.Load(*cfg); err != nil {
		return fail(err)
	}
	return 0
}

func cmdRun(args []string) int {
	fs := newSet("run")
	cfg := fs.String("config", defaultConfig, "config path")
	if err := fs.Parse(args); err != nil {
		usage()
		return 2
	}
	if fs.NArg() != 0 {
		usage()
		return 2
	}
	f, err := config.Load(*cfg)
	if err != nil {
		return fail(err)
	}
	s := &serve.Server{File: f}
	if err := s.Run(nil); err != nil {
		return fail(err)
	}
	return 0
}

func cmdReload(args []string) int {
	fs := newSet("reload")
	cfg := fs.String("config", defaultConfig, "config path")
	pid := fs.String("pid", "", "pid file")
	if err := fs.Parse(args); err != nil {
		usage()
		return 2
	}
	if fs.NArg() != 0 {
		usage()
		return 2
	}
	path := *pid
	if path == "" {
		f, err := config.Load(*cfg)
		if err != nil {
			return fail(err)
		}
		path = f.PIDFile
	}
	if path == "" {
		return fail(errors.New("bad_config"))
	}
	if err := signalPID(path); err != nil {
		return fail(err)
	}
	return 0
}

func cmdDebug(args []string) int {
	fs := newSet("debug")
	cfg := fs.String("config", defaultConfig, "config path")
	name := fs.String("service", "", "service name")
	peer := fs.String("peer", "", "peer address")
	if err := fs.Parse(args); err != nil {
		usage()
		return 2
	}
	if fs.NArg() != 0 || *name == "" || *peer == "" {
		usage()
		return 2
	}
	f, err := config.Load(*cfg)
	if err != nil {
		return fail(err)
	}
	d, err := decide(f, *name, *peer)
	if err != nil {
		return fail(err)
	}
	fmt.Fprintln(stdout, d)
	return 0
}

// cmdSetupDirs creates the state directories the daemon checks at start,
// owned by run_as (serve.SetupDirs). It runs as root, at boot, before the
// sandboxed daemon. --print changes nothing. A failure prints its whole
// message, which says what is wrong, not only the code.
func cmdSetupDirs(args []string) int {
	fs := newSet("setup-dirs")
	cfg := fs.String("config", defaultConfig, "config path")
	print := fs.Bool("print", false, "print what would be done")
	if err := fs.Parse(args); err != nil {
		usage()
		return 2
	}
	if fs.NArg() != 0 {
		usage()
		return 2
	}
	// Only what setup-dirs needs: root parses no key or certificate.
	f, err := config.LoadDirs(*cfg)
	if err != nil {
		return fail(err)
	}
	if err := serve.SetupDirs(f, !*print, stdout); err != nil {
		if serve.Code(err) == "backend" {
			return fail(err)
		}
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

// cmdResetState is root's break-glass: it removes the fleet daemon's lease
// state file (serve.ResetState), so the next start is cold. Stop the
// daemon first. A failure prints its whole message.
func cmdResetState(args []string) int {
	fs := newSet("reset-state")
	cfg := fs.String("config", defaultConfig, "config path")
	if err := fs.Parse(args); err != nil {
		usage()
		return 2
	}
	if fs.NArg() != 0 {
		usage()
		return 2
	}
	f, err := config.LoadDirs(*cfg)
	if err != nil {
		return fail(err)
	}
	if err := serve.ResetState(f, stdout); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

// decide reports accept or deny for one peer against the named service.
// It reads the file's service list and does not bind.
func decide(f *config.File, name, peer string) (string, error) {
	if f == nil {
		return "", errors.New("bad_config")
	}
	var svc *config.Service
	for i := range f.Services {
		if f.Services[i].Name == name {
			svc = &f.Services[i]
			break
		}
	}
	if svc == nil {
		return "", errors.New("bad_name")
	}
	if policy.Allow(net.ParseIP(peer), svc.Nets) {
		return "accept", nil
	}
	return "deny", nil
}

// signalPID sends SIGHUP to the pid in path. The file must be a regular
// file, not a symlink, and not group- or other-writable. A non-root caller
// needs it owned by root or itself. Root accepts any owner, but then the
// process must run as that owner (pid_owner), so the file's owner vouches
// only for its own process. On Linux the pid must also be running this
// sinetd binary (pid_mismatch), and the signal goes through a pidfd opened
// before those checks, so a reused pid is never signalled.
func signalPID(path string) error {
	b, owner, err := config.ReadOwned(path, 64)
	if err != nil {
		return err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 1 {
		return errors.New("bad_config")
	}
	return hangUp(pid, owner)
}

func writePID(path string, pid int) error {
	return serve.WritePID(path, pid)
}
