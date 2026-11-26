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
	{"argv_on_proxy", "A proxy service, or a signed proxy row, names a command.", "A person can remove command from the proxy service or make it an exec service."},
	{"backend", "An error with no stable code, such as an I/O error reading a file, a failed dial or a failed signal, reported without its text (except by reset-state, which prints its whole error) so no address or path is written.", "Run the same read-only command again and check, without changing them, the files and processes it touches; the daemon's log line names the service."},
	{"bad_action", "A grant's lease names an action other than the listen action.", "Nothing was applied here; the control plane's operator can sign a listen lease."},
	{"bad_addr", "A PROXY protocol v2 header could not be built because the peer or local address has no IP address and port.", "The connection was not proxied; a person can limit proxy_protocol to a TCP or UDP service with an IP listen address."},
	{"bad_allow", "An allow entry is not a CIDR, the list has more than 32 entries, or a unix: listener has an allow list.", "A person can write each allow entry as a CIDR such as 10.8.0.0/24, keep to 32, and give unix: listeners none."},
	{"bad_argv", "A command is empty or longer than 32 arguments, or the exec helper was started with a malformed argument list.", "A person can give command one to 32 arguments with an absolute program path first."},
	{"bad_backend", "A service's backend is not exec or proxy.", "A person can set backend to \"exec\" or \"proxy\"."},
	{"bad_bind", "A bind value is not loopback, public or a literal IP address, or is 0.0.0.0 or ::.", "A person can use bind = \"loopback\", \"public\" or one specific IP address, loopback being the narrowest."},
	{"bad_cert", "A TLS service is missing cert or key, a non-TLS service or row names one, a certificate, key or client CA cannot be read, parsed, paired or has the wrong owner or mode, or a signed row's cert hashes are malformed or do not match the files in cert_dir.", "Check whether the files exist, parse as PEM, belong together and match the signed hashes; a person can fix them, keeping keys at 0600 owned by the daemon or 0640 root:<daemon group>, and name cert and key only with tls = true."},
	{"bad_config", "The config file is not valid TOML or has an unknown field, a command was given no config or pid file it needs, or the pid file does not hold a pid above 1.", "Check the TOML at the field --json names; a person can fix it or remove the unknown field or point reload at the daemon's pid file with --pid or pid_file."},
	{"bad_control_pubkey", "The control public key file is unreadable, not a trusted file, or not a base64 32-byte Ed25519 key.", "Check control_pub_file; a person can write the control plane's base64 Ed25519 public key there, owned by root and not group- or other-writable."},
	{"bad_cps", "A cps value is not n/seconds with n from 1 to 1000000 and seconds from 1 to 86400.", "A person can write cps as, for example, \"20/10\"."},
	{"bad_expiry", "A grant's lease has no positive expiry.", "Nothing was applied here; the control plane's operator can sign the lease with an expiry."},
	{"bad_field", "A command argument or a signed text field is empty or too long, or holds a newline, a NUL or, in a signed field, any control character.", "A person can remove empty arguments and control characters, and keep each argument to 256 bytes."},
	{"bad_host", "host_id is empty, longer than 128 bytes or holds a space or control character, or a lease names another host.", "Check host_id against the id the control plane knows; a person can correct it."},
	{"bad_id", "A signed row's uid or gid is not a valid decimal id in the one spelling the table allows.", "The listeners are as they were; the control plane's operator can sign the row with decimal ids, no sign and no leading zero, under a new lease with a fresh nonce and a higher seq."},
	{"bad_idle", "An idle value is not a whole number of seconds from 1s to 24h.", "A person can write idle as a Go duration such as \"30s\" or \"5m\"."},
	{"bad_ids", "setuid_to or setgid_to is empty, has more than 64 ids, repeats one, or holds 0 or an id out of range.", "A person can list 1 to 64 distinct non-zero ids, the same as the unit's sandbox.setuid_to and setgid_to."},
	{"bad_instances", "instances is below 1 or above 4096.", "A person can set instances between 1 and 4096, or leave it out for the default of 40."},
	{"bad_key", "The lease signing helper was given a private key of the wrong size; the daemon itself never signs.", "The caller of the signing helper (a person or the control plane) passes a 64-byte Ed25519 private key."},
	{"bad_listen", "A listen value is not tcp/ip:port, udp/ip:port or unix:/absolute/path, a unix listener sets wait, a socket path holds something else, or a socket could not be handed to a child.", "A person can write listen as, for example, \"tcp/127.0.0.1:9418\" or \"unix:/run/sinetd/x.sock\", or decide what to do with whatever is at a socket path."},
	{"bad_name", "A service name is not 1 to 63 lowercase letters, digits and dashes starting with a letter, or debug was given a name that is not in the file.", "Check the name against the file's [[service]] names; a person can rename a service to one such as \"git\"."},
	{"bad_nonce", "A grant's lease nonce is not 32 lowercase hex digits.", "Nothing was applied here; the control plane's operator can sign the lease with a fresh 16-byte nonce."},
	{"bad_order", "A signed listen table's rows are not sorted by name.", "The listeners are as they were and this lease's nonce is spent; the control plane's operator can sign the canonical table under a new lease with a fresh nonce and a higher seq."},
	{"bad_path", "A path field is empty where it is needed, not absolute, not clean, or holds a control character.", "A person can give the named field an absolute, clean path with no control characters, such as /run/sinetd/nonces."},
	{"bad_port", "A bind/port port is outside 1 to 65535, a listen port is above 65535 or not a number, or a UDP listen port is 0.", "A person can set a port from 1 to 65535."},
	{"bad_proto", "proto is not tcp or udp, or a PROXY header was asked for a protocol other than TCP or UDP.", "A person can set proto to \"tcp\" or \"udp\"."},
	{"bad_proxy_protocol", "proxy_protocol is not off or v2, or v2 is set on an exec service.", "A person can set proxy_protocol to \"off\" or \"v2\", and v2 only on a proxy service."},
	{"bad_run_as", "run_as is not uid:gid in decimal.", "A person can write run_as as, for example, \"65532:65532\"."},
	{"bad_seq", "A v2 listen table's seq line is missing or misspelt, or its seq lies outside the window its lease's expiry allows.", "Nothing was applied here; the control plane's operator can sign a v2 table whose seq is its issue time in microseconds."},
	{"bad_signature", "A grant's lease signature is not valid base64 or does not verify against the pinned control key.", "Nothing was applied here; check whether control_pub_file holds the key the control plane signs with, and the operator decides which key is right."},
	{"bad_source", "source is not local or fleet, or a reload changed it.", "A person can set source to \"local\" or \"fleet\"; changing it on a running daemon is the operator's decision."},
	{"bad_stderr", "stderr is not socket or log.", "A person can set stderr to \"socket\" or \"log\"."},
	{"bad_table", "A signed listen table does not parse: a wrong header, row count, row shape or trailing data.", "The listeners are as they were and this lease's nonce may be spent; the control plane's operator can sign a corrected table under a new lease with a fresh nonce and a higher seq."},
	{"bad_upstream", "A proxy upstream is not 127.0.0.1:port, [::1]:port or a socket path under upstream_root.", "A person can point upstream at a loopback port or a socket beneath upstream_root; hostnames are never resolved."},
	{"bad_user", "A user or group does not resolve, a group is given without a user, a decimal user has no group, or an id is out of range.", "A person can give user and group, both, as names that exist or as decimal ids."},
	{"bad_version", "The file's version is not sinetd/1.", "A person can set version = \"sinetd/1\" at the top of the file."},
	{"busy", "Another grant or a reload was being applied when this grant arrived.", "Wait for the current apply to finish; the agent delivering grants sends it again."},
	{"child_caps", "The exec helper could not clear every capability, or found one still held, before exec.", "Nothing ran; check what the unit grants (only net_bind_service, setuid and setgid are expected) and the kernel; the operator decides any unit change."},
	{"child_fds", "The exec helper could not mark its descriptors above 2 close-on-exec.", "Nothing ran; check the host's /proc and descriptor limits; the operator decides any change."},
	{"child_timeout", "The exec helper did not report within 5 seconds and was killed.", "That connection was closed; look for a process of the service's uid that halts its helpers, and for host load."},
	{"closed", "The server was already closed, or closed while it started or reloaded.", "This server will not reopen; starting a new daemon is the operator's step."},
	{"config_missing", "The config file does not exist.", "Check the path given with --config; a person can create the file."},
	{"config_perm", "The config file, or the pid file reload reads, is not a regular file, is group- or other-writable, or has an owner the rules do not accept (a key, certificate or control key with that fault is bad_cert or bad_control_pubkey).", "Check the file's owner and mode; a person can make it owned by root (or by the daemon for its own pid file) and not group- or other-writable."},
	{"config_symlink", "The config file or the pid file is a symlink, which sinetd never follows (a linked key or certificate is bad_cert).", "Check which real file --config or --pid should name instead of the link; a person can change pid_file."},
	{"control_pubkey_changed", "A reload found a control public key different from the one pinned at start, so the daemon closed every listener and exited with status 1.", "The daemon exited; a person can put back the pinned key, or the operator can deliberately restart the unit with the new key."},
	{"drop_denied", "The exec helper's setgroups, setresgid or setresuid was refused with EPERM.", "Nothing ran; a person can list the service's ids in the unit's sandbox.setuid_to and setgid_to (and in [daemon] to catch it at check), or the operator can give the unit setuid and setgid."},
	{"drop_failed", "The exec helper could not be started, could not take the service's ids, found the wrong ids afterwards, or sent an unknown status.", "Nothing ran; check the service's user and group and the daemon's privileges; a person decides any change."},
	{"drop_required", "An exec service has no user, or its uid or gid is the daemon's, and lab_exec_as_daemon is not set.", "A person can give the service its own user and group, different from run_as."},
	{"drop_unsupported", "A service names a user on a kernel other than Linux, where sinetd cannot change a child's ids.", "A person can run user-separated services on Linux; lab_exec_as_daemon runs every child as the daemon and is for a developer machine only, the operator's choice."},
	{"duplicate_name", "Two services, or two signed rows, share a name.", "A person can give every service a distinct name."},
	{"exec_failed", "The exec helper's final exec of the service program failed for a reason other than a missing or forbidden program.", "Nothing ran; check whether the program is a valid executable for this host's architecture and its interpreter exists."},
	{"exec_not_found", "A command's program does not exist, is not a regular file or is not executable, or the sandbox refused to execute it (EACCES), as a program outside /usr is under sahinit.", "Check command[0]; a person can install the program at that absolute path, under /usr when the daemon runs under sahinit."},
	{"exec_relative", "A command's program path is not absolute and clean.", "A person can write command[0] as an absolute path such as /usr/bin/git."},
	{"expired", "A grant's lease has expired.", "Nothing was applied here; check both clocks, and the control plane's operator can sign a fresh lease."},
	{"expiry_too_far", "A grant's lease expires more than 300 seconds from now.", "Nothing was applied here; check both clocks, and the control plane's operator can sign leases of at most 300 seconds."},
	{"file_size", "A file sinetd reads is larger than its limit (64 KiB for the config).", "Check that the path names the file intended; a person can shrink the file."},
	{"grant_path", "The grant socket could not be created, or something other than a stale socket is at its path.", "Check what is at grant_socket and its directory; a person decides whether to remove it."},
	{"id_unlisted", "An exec service's uid or gid is not in [daemon] setuid_to or setgid_to.", "A person can use an id already listed, or the operator can add the id to the unit's sandbox lists and to [daemon] setuid_to and setgid_to."},
	{"key_perm", "A private key is readable by other, group-readable when owned by the daemon, or not readable by the daemon in the root-owned layout, and every caller reports this as bad_cert, not on its own.", "A person can make the key 0600 owned by the daemon's uid, or 0640 root:<daemon group>."},
	{"kill_failed", "Ending a child's process group failed, or the daemon could not switch its effective uid back afterwards and exited.", "Check the unit's setuid privilege and id lists; after an exit with reason euid_not_restored the supervisor brings the daemon back; the operator decides any unit change."},
	{"lab_fleet", "lab_exec_as_daemon is set in a fleet file.", "A person can remove lab_exec_as_daemon from the fleet file; it is for a local developer machine only."},
	{"lease_stale", "A lease's seq is at or below the high-water mark, or a v1 table arrived after a v2 one applied.", "The control plane's operator can sign a newer v2 lease; if the mark is ahead of anything it can sign, stopping the daemon, running reset-state, which forgets the mark and the nonces, so a revoked lease may apply again, and starting it is the operator's decision."},
	{"lease_state", "The lease state file could not be written, so the lease was refused after its nonce was recorded in memory.", "Check whether nonce_file's filesystem has space and its directory is the daemon's; the operator decides any change, and the control plane sends a fresh lease."},
	{"lease_state_ahead", "The lease state file's mark or a nonce expiry is beyond the clock plus 330 seconds, so the clock stepped back; the daemon starts cold and keeps that state.", "The operator can fix the host clock; if leases stay lease_stale, stopping the daemon, running reset-state, which forgets the mark and the nonces, so a revoked lease may apply again, and starting it is the operator's decision."},
	{"lease_state_bad", "The lease state file at start is malformed, so nothing in it was loaded and the daemon starts cold.", "Nothing is needed for leases that expire after the cold window; find what wrote the file, since only the daemon should."},
	{"lease_state_cold", "The daemon started without usable lease state and refuses a lease that expires within 300 seconds of its start.", "Wait: a lease that expires later applies, and a fresh 300-second lease applies about a second after the daemon comes up."},
	{"lease_state_full", "The lease state already holds 4096 live nonces, so the lease was refused.", "Wait for nonces to expire with their leases; the control plane's operator can send fewer leases."},
	{"lease_state_legacy", "The lease state file at start is the older sinetd-nonces/1 format, which has no mark and is not migrated, so the daemon starts cold.", "Nothing is needed; the next written state uses sinetd-state/2."},
	{"lease_state_mismatch", "The lease state file at start belongs to another control key or host, so the daemon starts cold.", "Nothing is needed if the operator moved to another key or host on purpose; otherwise check control_pub_file and host_id."},
	{"listen_form", "A service sets both listen and bind/port/proto, or neither.", "A person can use either listen = \"tcp/ip:port\" or bind, port and proto, not both."},
	{"malformed", "A grant frame or lease is not the expected JSON, has unknown fields, is truncated, or is the wrong lease version.", "Nothing was applied here; the agent delivering grants sends one canonical length-prefixed frame."},
	{"metrics_addr", "metrics is not tcp/<loopback ip>:port or unix:/absolute/path, or its unix: socket could not be created.", "A person can set metrics to a unix: path in the state directory (the production setting) or a loopback TCP address."},
	{"no_public_addr", "bind = \"public\" found no up, global-unicast, non-loopback IPv4 address.", "Check the host's public interface; a person can bind a literal address instead."},
	{"not_enrolled", "A fleet daemon has no control public key: control_pub_file is unset or missing.", "The operator enrols the host by writing the control plane's public key to control_pub_file."},
	{"overlap", "Two services listen on the same protocol and address.", "A person can give each service its own address or port."},
	{"oversized", "A grant frame, its payload or its table is larger than allowed, or has length zero.", "The listeners are as they were; the control plane's operator can send a smaller table under a new lease."},
	{"payload_mismatch", "A grant's payload does not match the hash the lease signs.", "Nothing was applied here; the agent delivering grants forwards the payload exactly as signed."},
	{"peer_uid", "A grant socket peer is neither root nor the daemon's uid.", "Only the agent, which runs with root privilege, delivers grants; the operator decides how it runs."},
	{"peer_unidentified", "The uid of a grant socket or unix: listener peer could not be read.", "Connect over a local Unix socket on a kernel that reports peer credentials."},
	{"pid_mismatch", "No process has the pid in the pid file, it is not running this sinetd executable, or that cannot be checked without CAP_SYS_PTRACE or the daemon's capabilities.", "Check whether the daemon is running; a person can reload as root or restart the unit, which an upgrade needs anyway."},
	{"pid_owner", "Run as root, the process in the pid file does not run as the pid file's owner.", "Check whether the pid file is the daemon's own and the pid is the daemon's."},
	{"pidfd_unsupported", "The kernel has no pidfd_open, so reload cannot signal the pid safely.", "A person can restart the unit instead of reloading or move to a kernel of 5.3 or later."},
	{"public_allow", "A service on a non-loopback address has an empty allow list.", "A person can list in allow the narrowest peer nets that need to connect."},
	{"ready", "The supervisor's readiness fd in SAHINIT_READY_FD is not a valid fd or could not be written.", "The operator can start the daemon from its sahinit unit or leave SAHINIT_READY_FD unset."},
	{"replay", "A grant's nonce was already consumed, or the daemon has no nonce state.", "Nothing was applied here; the control plane's operator can sign a new lease with a fresh nonce."},
	{"restart_required", "A reload or a signed table changes something only a restart can: an address's backend, TLS mode or paths, wait mode, or nonce_file.", "The running generation is kept; restarting the unit to apply the change is the operator's decision."},
	{"root_refused", "A uid or gid of 0 is asked for a service, a signed row or run_as, or a root daemon would run a lab child as itself.", "A person can use non-zero ids, and never run lab_exec_as_daemon as root."},
	{"root_required", "setup-dirs (without --print) or reset-state was run by a user other than root.", "Use setup-dirs --print to see the plan; running it as root is a person's step."},
	{"run_as_mismatch", "The daemon is not running as the uid and gid in run_as.", "Check which ids the daemon runs as; the operator decides whether run_as or the unit is wrong."},
	{"run_as_required", "setup-dirs or reset-state needs [daemon] run_as and the file has none.", "A person can set run_as to the daemon's uid:gid."},
	{"seq_required", "require_seq is set and a v1 (unsequenced) table arrived.", "The control plane's operator can sign v2 tables; leaving require_seq unset turns off the seq check and is the operator's decision."},
	{"source_local", "A grant reached a local daemon, reset-state was run on a local file, or (as a degraded reason) the daemon serves its file.", "A local daemon serves the file's services; changing source to \"fleet\", which grants and reset-state need, is the operator's decision."},
	{"started", "The server was started twice.", "Nothing is needed: each daemon runs once, under the operator's supervisor."},
	{"state_dir", "A state directory or one of its parents is missing, a symlink (setup-dirs and reset-state), not a directory, owned by another uid or writable by group or other, or could not be made, or reset-state found something other than a removable regular file at nonce_file.", "Run sinetd setup-dirs --print to see each step and what it refuses; fixing it, or running setup-dirs as root, is a person's step; for a failed reset, look at what is at nonce_file."},
	{"too_many_services", "The file or a signed table has more than 64 services.", "A person can keep the file to 64 services."},
	{"udp_idle_required", "A UDP exec service has no idle, so its child could keep the socket and no peer would be gated again.", "A person can set idle on the UDP service, such as \"30s\"."},
	{"udp_nowait", "A UDP service sets wait = false.", "A person can leave wait out for UDP or set it true."},
	{"udp_tls", "A UDP service sets tls = true.", "A person can remove tls from the UDP service; sinetd's TLS is TCP only."},
	{"unix_unreachable", "A unix: listener admits only the daemon's uid, which no child or other client has outside the lab or a root daemon.", "A person can use a TCP listener, or a proxy with a Unix upstream, for that service."},
	{"upstream_on_exec", "An exec service, or a signed exec row, names an upstream.", "A person can remove upstream from the exec service or make it a proxy service."},
	{"usage", "The command line is not one sinetd accepts.", "Run sinetd with no arguments for the usage lines, or sinetd --skill for the guide."},
	{"wait_allow", "A TCP wait exec service without TLS has an allow list that does not admit every peer that can reach its socket.", "A person can drop wait or set tls = true; admitting every peer removes the filter and is the operator's decision."},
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
