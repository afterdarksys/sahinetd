// Command sinetd is the SAH inetd. It checks a config, runs the daemon,
// reloads it, reports one allow-list decision, creates the daemon's state
// directories, or removes its lease state file. For agents and scripts it
// also prints its code catalog (codes), its version and capabilities
// (version), an embedded guide (--skill), and --json results (json.go).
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

// commands are sinetd's subcommands. version's features name some of them.
var commands = map[string]func([]string) int{
	"check":       cmdCheck,
	"run":         cmdRun,
	"reload":      cmdReload,
	"debug":       cmdDebug,
	"setup-dirs":  cmdSetupDirs,
	"reset-state": cmdResetState,
	"codes":       cmdCodes,
	"version":     cmdVersion,
}

// readOnly reports whether a command line changes nothing on the host:
// check, debug, codes, version, --skill, and setup-dirs with --print.
// run, reload, reset-state and setup-dirs without --print change state and
// are a person's step (the agent guide lists them so, and a test checks).
func readOnly(args []string) bool {
	if skillMode(args) {
		return true
	}
	if len(args) == 0 {
		return false
	}
	switch args[0] {
	case "check", "debug", "codes", "version":
		return true
	case "setup-dirs":
		for _, a := range args[1:] {
			if a == "--print" || a == "-print" || a == "--print=true" {
				return true
			}
		}
	}
	return false
}

// run dispatches args. Exit 2 is only ever a usage error, written before
// any output; with --json anywhere on the line it is also a usage object.
func run(args []string) int {
	code := dispatch(args)
	if code == 2 && wantJSON(args) {
		writeJSON(usageJSON())
	}
	return code
}

func dispatch(args []string) int {
	if skillMode(args) {
		return runSkill(args)
	}
	if len(args) == 0 {
		usage()
		return 2
	}
	cmd, ok := commands[args[0]]
	if !ok {
		usage()
		return 2
	}
	return cmd(args[1:])
}

const usageLine = "usage: sinetd check|run|reload|debug|setup-dirs|reset-state [--config path]"

// usageText is every usage line, as a usage error prints them.
const usageText = usageLine + "\n       sinetd codes|version [--json]; sinetd --skill"

func usage() {
	fmt.Fprintln(stderr, usageText)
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
	asJSON := fs.Bool("json", false, "print one JSON object")
	if err := fs.Parse(args); err != nil {
		usage()
		return 2
	}
	if fs.NArg() != 0 {
		usage()
		return 2
	}
	f, err := config.Load(*cfg)
	if *asJSON {
		return checkJSON(*cfg, f, err)
	}
	if err != nil {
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
	asJSON := fs.Bool("json", false, "print one JSON object")
	if err := fs.Parse(args); err != nil {
		usage()
		return 2
	}
	if fs.NArg() != 0 {
		usage()
		return 2
	}
	res := reloadResult{V: 1}
	done := func(err error) int {
		if *asJSON {
			return reloadJSON(res, err)
		}
		if err != nil {
			return fail(err)
		}
		return 0
	}
	path := *pid
	if path == "" {
		res.Config = *cfg
		f, err := config.Load(*cfg)
		if err != nil {
			return done(err)
		}
		path = f.PIDFile
	}
	if path == "" {
		return done(errors.New("bad_config"))
	}
	res.PIDFile = path
	return done(signalPID(path))
}

func cmdDebug(args []string) int {
	fs := newSet("debug")
	cfg := fs.String("config", defaultConfig, "config path")
	name := fs.String("service", "", "service name")
	peer := fs.String("peer", "", "peer address")
	asJSON := fs.Bool("json", false, "print one JSON object")
	if err := fs.Parse(args); err != nil {
		usage()
		return 2
	}
	if fs.NArg() != 0 || *name == "" || *peer == "" {
		usage()
		return 2
	}
	f, err := config.Load(*cfg)
	if *asJSON {
		return debugJSON(*cfg, f, err, *name, *peer)
	}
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
	asJSON := fs.Bool("json", false, "print the plan as one JSON object (with --print)")
	if err := fs.Parse(args); err != nil {
		usage()
		return 2
	}
	if fs.NArg() != 0 || *asJSON && !*print {
		usage()
		return 2
	}
	// Only what setup-dirs needs: root parses no key or certificate.
	f, err := config.LoadDirs(*cfg)
	if *asJSON {
		return setupJSON(*cfg, f, err)
	}
	if err != nil {
		return fail(err)
	}
	if err := serve.SetupDirs(f, !*print, stdout); err != nil {
		return setupFail(err)
	}
	return 0
}

// setupFail prints a setup-dirs failure: its whole message, which says
// what is wrong, unless it has no stable code.
func setupFail(err error) int {
	if serve.Code(err) == "backend" {
		return fail(err)
	}
	fmt.Fprintln(stderr, err)
	return 1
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
	svc := findService(f, name)
	if svc == nil {
		return "", errors.New("bad_name")
	}
	if policy.Allow(net.ParseIP(peer), svc.Nets) {
		return "accept", nil
	}
	return "deny", nil
}

// findService returns the file's service called name, or nil.
func findService(f *config.File, name string) *config.Service {
	for i := range f.Services {
		if f.Services[i].Name == name {
			return &f.Services[i]
		}
	}
	return nil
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
