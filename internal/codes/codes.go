// Package codes is the catalog of every stable code sinetd can emit: the
// token before the first colon of an error, which `sinetd` prints on
// stderr, a grant receipt carries in "error", a `code` log line carries,
// and `--json` carries in "code". It is the one source of truth:
// serve.Code passes only a code listed here (anything else becomes
// backend), `sinetd codes` prints it, docs/codes.md is generated from it,
// and a test scans the source so a code cannot be emitted without an
// entry, or listed without being emitted.
//
// Threats: none at run time; this is a table of fixed text. Its sentences
// are shown to operators and agents as advice, so they must be true of the
// code: they are written from the code paths that emit each code.
package codes

import (
	"sort"
	"strings"
)

// Entry is one code with what it means and what to do about it, each one
// sentence.
type Entry struct {
	Code    string `json:"code"`
	Meaning string `json:"meaning"`
	Fix     string `json:"fix"`
}

// Catalog is every code, sorted by code.
var Catalog = []Entry{
	{"argv_on_proxy", "A proxy service, or a signed proxy row, names a command.", "Remove command from the proxy service, or make it an exec service."},
	{"backend", "An error with no stable code, such as an I/O error reading a file, a failed dial or a failed signal, reported without its text (except by reset-state, which prints its whole error) so no address or path is written.", "Run the command again as the same user and check the files and processes it touches; the daemon's log line has the service."},
	{"bad_action", "A grant's lease names an action other than the listen action.", "Have the control plane sign a listen lease; the daemon changed nothing."},
	{"bad_addr", "A PROXY protocol v2 header could not be built because the peer or local address has no IP address and port.", "Use proxy_protocol only on a TCP or UDP service with an IP listen address; the connection was not proxied."},
	{"bad_allow", "An allow entry is not a CIDR, the list has more than 32 entries, or a unix: listener has an allow list.", "Write each allow entry as a CIDR such as 10.8.0.0/24, keep to 32, and give unix: listeners none."},
	{"bad_argv", "A command is empty or longer than 32 arguments, or the exec helper was started with a malformed argument list.", "Give command one to 32 arguments with an absolute program path first."},
	{"bad_backend", "A service's backend is not exec or proxy.", "Set backend to \"exec\" or \"proxy\"."},
	{"bad_bind", "A bind value is not loopback, public or a literal IP address, or is 0.0.0.0 or ::.", "Use bind = \"loopback\", \"public\" or one specific IP address."},
	{"bad_cert", "A TLS service is missing cert or key, a non-TLS service or row names one, a certificate, key or client CA cannot be read, parsed, paired or has the wrong owner or mode, or a signed row's cert hashes are malformed or do not match the files in cert_dir.", "Name both cert and key only with tls = true, and check the files exist, parse as PEM, belong together, match the signed hashes and follow the key layouts (0600 owned by the daemon, or 0640 root:<daemon group>)."},
	{"bad_config", "The config file is not valid TOML or has an unknown field, a command was given no config or pid file it needs, or the pid file does not hold a pid above 1.", "Fix the TOML or remove the unknown field (--json names it), or give reload a pid file holding the daemon's pid with --pid or pid_file."},
	{"bad_control_pubkey", "The control public key file is unreadable, not a trusted file, or not a base64 32-byte Ed25519 key.", "Write the control plane's base64 Ed25519 public key to control_pub_file, owned by root and not group- or other-writable."},
	{"bad_cps", "A cps value is not n/seconds with n from 1 to 1000000 and seconds from 1 to 86400.", "Write cps as, for example, \"20/10\"."},
	{"bad_expiry", "A grant's lease has no positive expiry.", "Have the control plane sign the lease with an expiry; the daemon changed nothing."},
	{"bad_field", "A command argument or a signed text field is empty or too long, or holds a newline, a NUL or, in a signed field, any control character.", "Remove empty arguments and control characters, and keep each argument to 256 bytes."},
	{"bad_host", "host_id is empty, longer than 128 bytes or holds a space or control character, or a lease names another host.", "Set host_id to this host's id as the control plane knows it."},
	{"bad_id", "A signed row's uid or gid is not a valid decimal id in the one spelling the table allows.", "Have the control plane sign the row with decimal ids, no sign and no leading zero, under a new lease with a fresh nonce and a higher seq; the listeners are unchanged."},
	{"bad_idle", "An idle value is not a whole number of seconds from 1s to 24h.", "Write idle as a Go duration such as \"30s\" or \"5m\"."},
	{"bad_ids", "setuid_to or setgid_to is empty, has more than 64 ids, repeats one, or holds 0 or an id out of range.", "List 1 to 64 distinct non-zero ids, the same as the unit's sandbox.setuid_to and setgid_to."},
	{"bad_instances", "instances is below 1 or above 4096.", "Set instances between 1 and 4096, or leave it out for the default of 40."},
	{"bad_key", "The lease signing helper was given a private key of the wrong size; the daemon itself never signs.", "Pass a 64-byte Ed25519 private key to the signing helper."},
	{"bad_listen", "A listen value is not tcp/ip:port, udp/ip:port or unix:/absolute/path, a unix listener sets wait, a socket path holds something else, or a socket could not be handed to a child.", "Write listen as, for example, \"tcp/127.0.0.1:9418\" or \"unix:/run/sinetd/x.sock\", and remove whatever is at a socket path."},
	{"bad_name", "A service name is not 1 to 63 lowercase letters, digits and dashes starting with a letter, or debug was given a name that is not in the file.", "Use a name such as \"git\" and check it against the file's [[service]] names."},
	{"bad_nonce", "A grant's lease nonce is not 32 lowercase hex digits.", "Have the control plane sign the lease with a fresh 16-byte nonce; the daemon changed nothing."},
	{"bad_order", "A signed listen table's rows are not sorted by name.", "Have the control plane sign the canonical table under a new lease with a fresh nonce and a higher seq, since this lease's nonce is already spent; the listeners are unchanged."},
	{"bad_path", "A path field is empty where it is needed, not absolute, not clean, or holds a NUL byte.", "Give the named field an absolute, clean path such as /run/sinetd/nonces."},
	{"bad_port", "A bind/port port is outside 1 to 65535, a listen port is above 65535 or not a number, or a UDP listen port is 0.", "Set a port from 1 to 65535."},
	{"bad_proto", "proto is not tcp or udp, or a PROXY header was asked for a protocol other than TCP or UDP.", "Set proto to \"tcp\" or \"udp\"."},
	{"bad_proxy_protocol", "proxy_protocol is not off or v2, or v2 is set on an exec service.", "Set proxy_protocol to \"off\" or \"v2\", and only on a proxy service."},
	{"bad_run_as", "run_as is not uid:gid in decimal.", "Write run_as as, for example, \"65532:65532\"."},
	{"bad_seq", "A v2 listen table's seq line is missing or misspelt, or its seq lies outside the window its lease's expiry allows.", "Have the control plane sign a v2 table whose seq is its issue time in microseconds; the daemon changed nothing."},
	{"bad_signature", "A grant's lease signature is not valid base64 or does not verify against the pinned control key.", "Check that control_pub_file holds the key the control plane signs with; the daemon changed nothing."},
	{"bad_source", "source is not local or fleet, or a reload changed it.", "Set source to \"local\" or \"fleet\", and restart the daemon to change it."},
	{"bad_stderr", "stderr is not socket or log.", "Set stderr to \"socket\" or \"log\"."},
	{"bad_table", "A signed listen table does not parse: a wrong header, row count, row shape or trailing data.", "Have the control plane sign a corrected table under a new lease with a fresh nonce and a higher seq, since this lease's nonce may already be spent; the listeners are unchanged."},
	{"bad_upstream", "A proxy upstream is not 127.0.0.1:port, [::1]:port or a socket path under upstream_root.", "Point upstream at a loopback port or a socket beneath upstream_root; hostnames are never resolved."},
	{"bad_user", "A user or group does not resolve, a group is given without a user, a decimal user has no group, or an id is out of range.", "Give user and group as names that exist or decimal ids, and always both."},
	{"bad_version", "The file's version is not sinetd/1.", "Set version = \"sinetd/1\" at the top of the file."},
	{"busy", "Another grant or a reload was being applied when this grant arrived.", "Send the grant again after the current apply finishes."},
	{"child_caps", "The exec helper could not clear every capability, or found one still held, before exec.", "Check the unit grants only net_bind_service, setuid and setgid, and that the kernel supports clearing the ambient set; nothing ran."},
	{"child_fds", "The exec helper could not mark its descriptors above 2 close-on-exec.", "Check the host's /proc and descriptor limits; nothing ran."},
	{"child_timeout", "The exec helper did not report within 5 seconds and was killed.", "Look for a process of the service's uid stopping its helpers, and for host load; that connection was dropped."},
	{"closed", "The server was already closed, or closed while it started or reloaded.", "Start a new daemon; a closed one does not reopen."},
	{"config_missing", "The config file does not exist.", "Create the file or pass the right path with --config."},
	{"config_perm", "The config file, or the pid file reload reads, is not a regular file, is group- or other-writable, or has an owner the rules do not accept (a key, certificate or control key with that fault is bad_cert or bad_control_pubkey).", "chown the file to root (or the daemon for its own pid file) and chmod go-w it."},
	{"config_symlink", "The config file or the pid file is a symlink, which sinetd never follows (a linked key or certificate is bad_cert).", "Point --config, or --pid and pid_file, at the real file instead of a link."},
	{"control_pubkey_changed", "A reload found a control public key different from the one pinned at start, so the daemon closed every listener and exited with status 1.", "Put back the pinned key, or restart the unit deliberately with the new key, since the daemon exits rather than keep serving."},
	{"drop_denied", "The exec helper's setgroups, setresgid or setresuid was refused with EPERM.", "Give the unit setuid and setgid and list the service's ids in sandbox.setuid_to and setgid_to (and in [daemon] to catch it at check); nothing ran."},
	{"drop_failed", "The exec helper could not be started, could not take the service's ids, found the wrong ids afterwards, or sent an unknown status.", "Check the service's user and group and the daemon's capabilities; nothing ran."},
	{"drop_required", "An exec service has no user, or its uid or gid is the daemon's, and lab_exec_as_daemon is not set.", "Give the service its own user and group, different from run_as."},
	{"drop_unsupported", "A service names a user on a kernel other than Linux, where sinetd cannot change a child's ids.", "Run user-separated services on Linux, or, on a developer machine only, leave user out and set lab_exec_as_daemon."},
	{"duplicate_name", "Two services, or two signed rows, share a name.", "Give every service a distinct name."},
	{"exec_failed", "The exec helper's final exec of the service program failed for a reason other than a missing or forbidden program.", "Check the program is a valid executable for this host's architecture and its interpreter exists; nothing ran."},
	{"exec_not_found", "A command's program does not exist, is not a regular file or is not executable, or the sandbox refused to execute it (EACCES), as a program outside /usr is under sahinit.", "Install the program at the absolute path in command[0], and under sahinit keep it under /usr, which the sandbox lets a child execute."},
	{"exec_relative", "A command's program path is not absolute and clean.", "Write command[0] as an absolute path such as /usr/bin/git."},
	{"expired", "A grant's lease has expired.", "Have the control plane sign a fresh lease and check both clocks; the daemon changed nothing."},
	{"expiry_too_far", "A grant's lease expires more than 300 seconds from now.", "Have the control plane sign leases of at most 300 seconds and check both clocks; the daemon changed nothing."},
	{"file_size", "A file sinetd reads is larger than its limit (64 KiB for the config).", "Shrink the file, or check that the path names the file intended."},
	{"grant_path", "The grant socket could not be created, or something other than a stale socket is at its path.", "Remove what is at grant_socket and check its directory passes the state directory rules."},
	{"id_unlisted", "An exec service's uid or gid is not in [daemon] setuid_to or setgid_to.", "Add the id to the unit's sandbox lists and to [daemon] setuid_to and setgid_to, or use a listed id."},
	{"key_perm", "A private key is readable by other, group-readable when owned by the daemon, or not readable by the daemon in the root-owned layout, and every caller reports this as bad_cert, not on its own.", "Make the key 0600 owned by the daemon's uid, or 0640 root:<daemon group>."},
	{"kill_failed", "Ending a child's process group failed, or the daemon could not switch its effective uid back afterwards and exited.", "Check the unit's setuid capability and id lists; after an exit with reason euid_not_restored let the supervisor restart the daemon."},
	{"lab_fleet", "lab_exec_as_daemon is set in a fleet file.", "Remove lab_exec_as_daemon; it is for a local developer machine only."},
	{"lease_stale", "A lease's seq is at or below the high-water mark, or a v1 table arrived after a v2 one applied.", "Have the control plane sign a newer v2 lease; if the mark is ahead of anything it can sign, a human stops the daemon, runs reset-state and starts it."},
	{"lease_state", "The lease state file could not be written, so the lease was refused after its nonce was recorded in memory.", "Check that nonce_file's filesystem has space and its directory is the daemon's and writable by it, then have the control plane send a fresh lease."},
	{"lease_state_ahead", "The lease state file's mark or a nonce expiry is beyond the clock plus 330 seconds, so the clock stepped back; the daemon starts cold and keeps that state.", "Fix the host clock; if leases stay lease_stale a human stops the daemon, runs reset-state and starts it."},
	{"lease_state_bad", "The lease state file at start is malformed, so nothing in it was loaded and the daemon starts cold.", "Nothing is needed for leases that expire after the cold window; find what wrote the file, since only the daemon should."},
	{"lease_state_cold", "The daemon started without usable lease state and refuses a lease that expires within 300 seconds of its start.", "Wait: a lease that expires later applies, and a fresh 300-second lease applies about a second after start."},
	{"lease_state_full", "The lease state already holds 4096 live nonces, so the lease was refused.", "Have the control plane send fewer leases; nonces drop out as their leases expire."},
	{"lease_state_legacy", "The lease state file at start is the older sinetd-nonces/1 format, which has no mark and is not migrated, so the daemon starts cold.", "Nothing is needed; the next written state uses sinetd-state/2."},
	{"lease_state_mismatch", "The lease state file at start belongs to another control key or host, so the daemon starts cold.", "Nothing is needed after a deliberate key or host change; otherwise check control_pub_file and host_id."},
	{"listen_form", "A service sets both listen and bind/port/proto, or neither.", "Use either listen = \"tcp/ip:port\" or bind, port and proto, not both."},
	{"malformed", "A grant frame or lease is not the expected JSON, has unknown fields, is truncated, or is the wrong lease version.", "Have the agent send one canonical length-prefixed frame; the daemon changed nothing."},
	{"metrics_addr", "metrics is not tcp/<loopback ip>:port or unix:/absolute/path, or its unix: socket could not be created.", "Set metrics to a loopback TCP address or, for production, a unix: path in the state directory."},
	{"no_public_addr", "bind = \"public\" found no up, global-unicast, non-loopback IPv4 address.", "Bring up the host's public interface or bind a literal address."},
	{"not_enrolled", "A fleet daemon has no control public key: control_pub_file is unset or missing.", "Enrol the host: write the control plane's public key to control_pub_file."},
	{"overlap", "Two services listen on the same protocol and address.", "Give each service its own address or port."},
	{"oversized", "A grant frame, its payload or its table is larger than allowed, or has length zero.", "Have the control plane send a smaller table under a new lease; the listeners are unchanged."},
	{"payload_mismatch", "A grant's payload does not match the hash the lease signs.", "Have the agent forward the payload unchanged; the daemon changed nothing."},
	{"peer_uid", "A grant socket peer is neither root nor the daemon's uid.", "Deliver grants from the agent running as root."},
	{"peer_unidentified", "The uid of a grant socket or unix: listener peer could not be read.", "Connect over a local Unix socket on a kernel that reports peer credentials."},
	{"pid_mismatch", "No process has the pid in the pid file, it is not running this sinetd executable, or that cannot be checked without CAP_SYS_PTRACE or the daemon's capabilities.", "Check the daemon runs, then reload as host root, or restart the unit, which is needed anyway after a binary upgrade."},
	{"pid_owner", "Run as root, the process in the pid file does not run as the pid file's owner.", "Check the pid file is the daemon's own and the pid is the daemon's."},
	{"pidfd_unsupported", "The kernel has no pidfd_open, so reload cannot signal the pid safely.", "Restart the unit instead, or run a kernel of 5.3 or later."},
	{"public_allow", "A service on a non-loopback address has an empty allow list.", "List the peer nets that may connect in allow."},
	{"ready", "The supervisor's readiness fd in SAHINIT_READY_FD is not a valid fd or could not be written.", "Start the daemon from its sahinit unit, or unset SAHINIT_READY_FD."},
	{"replay", "A grant's nonce was already consumed, or the daemon has no nonce state.", "Have the control plane sign a new lease with a fresh nonce; the daemon changed nothing."},
	{"restart_required", "A reload or a signed table changes something only a restart can: an address's backend, TLS mode or paths, wait mode, or nonce_file.", "Restart the unit to apply the change; the running generation is kept."},
	{"root_refused", "A uid or gid of 0 is asked for a service, a signed row or run_as, or a root daemon would run a lab child as itself.", "Use non-zero ids, and never run lab_exec_as_daemon as root."},
	{"root_required", "setup-dirs (without --print) or reset-state was run by a user other than root.", "Have a human run it as root, or use setup-dirs --print to see the plan."},
	{"run_as_mismatch", "The daemon is not running as the uid and gid in run_as.", "Run the daemon as run_as, or correct run_as."},
	{"run_as_required", "setup-dirs or reset-state needs [daemon] run_as and the file has none.", "Set run_as to the daemon's uid:gid."},
	{"seq_required", "require_seq is set and a v1 (unsequenced) table arrived.", "Have the control plane sign v2 tables, or leave require_seq unset until it does."},
	{"source_local", "A grant reached a local daemon, reset-state was run on a local file, or (as a degraded reason) the daemon serves its file.", "Use source = \"fleet\" for grants and reset-state; a local daemon serves the file's services."},
	{"started", "The server was started twice.", "Start each daemon once."},
	{"state_dir", "A state directory or one of its parents is missing, a symlink (setup-dirs and reset-state), not a directory, owned by another uid or writable by group or other, or could not be made, or reset-state found something other than a removable regular file at nonce_file.", "Run sinetd setup-dirs --print to see each step and fix what it refuses, then have root run setup-dirs; for reset-state, look at what is at nonce_file."},
	{"too_many_services", "The file or a signed table has more than 64 services.", "Keep to 64 services."},
	{"udp_idle_required", "A UDP exec service has no idle, so its child could keep the socket and no peer would be gated again.", "Set idle on the UDP service, such as \"30s\"."},
	{"udp_nowait", "A UDP service sets wait = false.", "Leave wait out for UDP, or set it true."},
	{"udp_tls", "A UDP service sets tls = true.", "Remove tls from the UDP service; sinetd's TLS is TCP only."},
	{"unix_unreachable", "A unix: listener admits only the daemon's uid, which no child or other client has outside the lab or a root daemon.", "Use a TCP listener, or a proxy with a Unix upstream, for that service."},
	{"upstream_on_exec", "An exec service, or a signed exec row, names an upstream.", "Remove upstream from the exec service, or make it a proxy service."},
	{"usage", "The command line is not one sinetd accepts.", "Run sinetd with no arguments for the usage lines, or sinetd --skill for the guide."},
	{"wait_allow", "A TCP wait exec service without TLS has an allow list that does not admit every peer that can reach its socket.", "Allow every peer for that address family (0.0.0.0/0, ::/0, or all of 127.0.0.0/8 on loopback), set tls = true, or drop wait."},
}

// Token is a stable word that is not an error code: a log decision value,
// a metric reason, or a log reason. The source scan checks these too.
type Token struct {
	Token   string
	Where   string
	Meaning string
}

// Other lists the stable words besides codes, sorted by token.
var Other = []Token{
	{"accept", "log decision, debug", "The peer is inside the allow list and was admitted."},
	{"deny", "log decision, debug", "The peer is outside the allow list, or the list is empty."},
	{"euid_not_restored", "fatal log reason", "The daemon could not switch its effective uid back after a kill, and exited with status 1 (code kill_failed)."},
	{"exit", "log decision", "An exec child exited; the line has its status and duration."},
	{"lab_exec_as_daemon", "log decision, sinetd_degraded reason", "Lab mode is on: exec children run as the daemon, which is never for production."},
	{"lapsed", "sinetd_degraded reason", "The fleet lease expired and the listeners are closed until the next valid lease."},
	{"limit", "log decision", "The connection was refused by instances or cps."},
	{"missing", "lease_state_cold reason", "There was no lease state file at start."},
	{"no_lease", "sinetd_degraded reason", "A fleet daemon has not applied a lease since it started."},
	{"stale_temps_removed", "log decision", "Temp files a crash left beside nonce_file were removed at start."},
	{"suppressed", "log decision", "Refusal or stderr lines were left out by the rate limit; the line has the count."},
}

var known = func() map[string]bool {
	m := make(map[string]bool, len(Catalog))
	for _, e := range Catalog {
		m[e.Code] = true
	}
	return m
}()

// Known reports whether s is a code in the catalog.
func Known(s string) bool {
	return known[s]
}

// Lookup returns the entry for code.
func Lookup(code string) (Entry, bool) {
	i := sort.Search(len(Catalog), func(i int) bool { return Catalog[i].Code >= code })
	if i < len(Catalog) && Catalog[i].Code == code {
		return Catalog[i], true
	}
	return Entry{}, false
}

// Markdown is docs/codes.md.
func Markdown() string {
	var b strings.Builder
	b.WriteString("# sinetd codes\n\n")
	b.WriteString("<!-- Generated from internal/codes/codes.go by `go test ./internal/codes -run TestDocs -update`. Do not edit. -->\n\n")
	b.WriteString("Every failure sinetd reports is one stable code: the token before the first colon of an error. It is what `sinetd` prints on stderr, the `code` of a `--json` object, the `error` of a grant receipt, and the `code` of a daemon log line. An error with no stable code is reported as `backend`, without its text. `sinetd codes` prints this table and `sinetd codes --json` prints it as JSON.\n\n")
	b.WriteString("A test fails the build when the source can emit a code that is not here, or when a code here is emitted nowhere.\n\n")
	b.WriteString("| Code | Meaning | What to do |\n| --- | --- | --- |\n")
	for _, e := range Catalog {
		b.WriteString("| `" + e.Code + "` | " + cell(e.Meaning) + " | " + cell(e.Fix) + " |\n")
	}
	b.WriteString("\n## Other stable words\n\n")
	b.WriteString("These are not error codes and `sinetd codes` does not print them, but they are just as stable: log `decision` values and reasons, and the `reason` label of the `sinetd_degraded` metric (which can also be the code `source_local`).\n\n")
	b.WriteString("| Word | Where | Meaning |\n| --- | --- | --- |\n")
	for _, o := range Other {
		b.WriteString("| `" + o.Token + "` | " + cell(o.Where) + " | " + cell(o.Meaning) + " |\n")
	}
	return b.String()
}

func cell(s string) string {
	return strings.ReplaceAll(s, "|", "\\|")
}
