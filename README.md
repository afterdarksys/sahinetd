# sinetd

sinetd is a small inetd for the SAH suite. One static process owns the listen sockets. A service is either `exec` (the accepted socket is the child's stdin, stdout, and stderr) or `proxy` (a byte bridge to a local upstream). TLS 1.3 is a wrap on either backend. There is no HTTP router, no builtin chargen, and no SSH.

The binary is `sinetd`. Configuration is one TOML file, schema `sinetd/1`, default path `/etc/sinetd/sinetd.toml`. Unknown fields fail.

## Commands

```text
sinetd check  [--config path]
sinetd run    [--config path]
sinetd reload [--config path] [--pid path]
sinetd debug  --service name --peer ip [--config path]
sinetd setup-dirs [--config path] [--print]
sinetd reset-state [--config path]
sinetd codes [--json]
sinetd version [--json]
sinetd --skill
```

`check` exits 0 and prints nothing when the file is usable. It exits 1 on overlap, a missing binary, a bad certificate, or an allow list that does not parse. `run` refuses the same input. `reload` sends SIGHUP to the pid in `--pid`, or to `pid_file` from the config. A bad generation keeps the running one. The pid file must be a regular file, not a symlink, and not group- or other-writable. A non-root caller needs it owned by root or itself. Root accepts the file the daemon wrote as its own uid, but then the process must run as the file's owner (`pid_owner`). On Linux the process must run the same executable as `sinetd reload` (`pid_mismatch`), which root can check only with `CAP_SYS_PTRACE` (a host root has it; a default container does not), and the signal goes through a pidfd, so a reused pid is never signalled. After the binary is replaced by rename (an upgrade), the daemon still runs the old file, so `reload` from the new one is `pid_mismatch`: restart the unit instead, which is what loads the new code anyway. `debug` prints `accept` or `deny` for one peer against the file's allow list and does not bind. `setup-dirs` creates the daemon's state directories, as root, before it starts (see [Privilege model](#privilege-model)). `reset-state` is root's break-glass for the lease state file (see [Fleet](#fleet)).

Exit 1 is a failed check or run. Exit 2 is usage.

For agents and scripts: `check`, `debug`, `reload`, `setup-dirs --print`, `codes` and `version` take `--json` and then print exactly one JSON object on stdout (`"v": 1`, `"ok"`, and on failure `"code"` and `"message"`), with the same exit code and stderr as without it; a refused command line with `--json` is a `usage` object. `sinetd codes` prints every stable code with its meaning and fix (also `docs/codes.md`, generated from the same table). `sinetd version` lists the config schema, lease payloads, state format and features. `sinetd --skill` prints a usage guide for AI agents, embedded in the binary; `skills/install.sh` installs it from a checkout. The shapes are in `docs/plans/2026-11-26-agent-ux-contract.md`.

`[daemon] run_as = "65532:65532"` names the uid and gid the daemon runs as. `run` refuses to start as anyone else (`run_as_mismatch`), and `check` reads private keys as that identity would, so `check` run as root accepts exactly the key layouts the daemon can load. Without `run_as`, `check` judges keys as the user running it. Set it whenever `check` and `run` run as different users.

A private key must not be readable by other. Two layouts pass (anything else is `key_perm`, or `config_perm` for another owner):
- owned by the daemon's uid, readable by it, not group-readable (`65532:65532 0600`);
- owned by root and group-readable, with the daemon's own group, not group 0 (`root:65532 0640`).

A key readable only through a supplementary group is refused. `check` does not prove the daemon can search the key's directory.

## Local lab

`source = "local"` is the lab and outage path. It serves the services in the file and ignores fleet grants. Listeners are degraded, reason `source_local`.

```toml
version = "sinetd/1"

[daemon]
source = "local"
run_as = "65532:65532"

[[service]]
name = "git"
listen = "tcp/127.0.0.1:9418"
backend = "exec"
command = ["/usr/bin/git", "daemon", "--inetd", "--base-path=/srv/git"]
user = "70001"
group = "70001"
allow = ["127.0.0.0/8"]
```

Every exec service names a `user` other than the daemon's (see [Privilege model](#privilege-model)). `user` and `group` are names or decimal ids; a decimal `user` needs a `group`, and needs no user database, which the shipped unit's sandbox cannot read. The `user` field is Linux-only. On other kernels a requested uid is `drop_unsupported` and the child is not started.

`[daemon] lab_exec_as_daemon = true` is for a developer machine only: macOS, or Linux without root or caps. It lets an exec service without a user run as the daemon itself. It is refused in fleet mode (`lab_fleet`) and for a daemon running as root (`root_refused`), it is logged at warn level at start, and the listeners are degraded with reason `lab_exec_as_daemon`. A child that runs as the daemon can take the daemon over: never set it in production.

Production exec paths have to live under `/usr`. The sahinit unit's Landlock read set is `/etc/sinetd` and `/usr`, so a child inherits that and cannot execute `/bin/cat`. `/bin/cat` is a lab example only when the sandbox is not applied.

## Fleet

`source = "fleet"` ignores the file's service list at runtime. The file still parses, so a typo fails `check`. The host id and the control public key are required. Without the key, start returns `not_enrolled`.

Grants arrive as one frame on the grant socket. See `docs/listen-lease.md`. A lease lives at most 300 seconds. The same table hash only extends the deadline. A lapsed lease closes the listeners and the process stays up. The next valid lease opens them. `source = "local"` is how the host keeps serving through that window.

The lease state is kept in `[daemon] nonce_file` (default `/run/sinetd/nonces`, in the daemon's state directory), format `sinetd-state/2`: the control key's fingerprint and the host it belongs to, the highest signed `seq` applied (the high-water mark), whether a v2 lease has applied, and each consumed nonce with its lease's expiry. It is written by temp file, fsync, rename and directory fsync before the lease takes effect, so a lease cannot be replayed, or applied out of order, after a restart. A lease whose seq is at or below the mark is `lease_stale`, and so is a v1 table once a v2 one has applied. A daemon that starts without a readable, well-formed file for its own control key and host (missing, malformed, the older `sinetd-nonces/1` format, or another key or host) is cold, with no mark: it refuses a lease that expires within 300 seconds of its start (`lease_state_cold`), since an earlier instance may have taken it, and accepts one that expires later, so a fresh 300-second lease applies about a second after start and a 30-second lease waits about 270 seconds. While cold nothing is written; the mark is kept in memory and the first write carries it. A well-formed file whose mark or a nonce expiry is beyond the clock plus 330 s shows the clock stepped back (`lease_state_ahead`): the daemon is cold but keeps that mark and those nonces, so the step back cannot roll it back or replay a lease. `/run` is cleared at boot, so this happens after every reboot. A state that cannot be written refuses its lease (`lease_state`). `nonce_file` must live on a filesystem where no directory is world-writable: a local user who can fill that filesystem makes every grant fail with `lease_state` and the listeners lapse. Temp files a crash left beside it (`.nonces-*`) are removed at start. Changing `nonce_file` needs a restart.

`[daemon] require_seq = true` refuses a v1 (unsequenced) table outright (`seq_required`). It is the production setting once the control plane signs v2 tables. It defaults to false so a fleet can upgrade daemons first while the control plane still signs v1; a daemon refuses v1 anyway once it has applied a v2 lease. The deploy order is: daemons, then the control plane, then `require_seq`. A daemon from before this sees a v2 table as `bad_table` and changes nothing.

`sinetd reset-state` (root only) removes the state file, so the next start is cold. Use it when the mark is ahead of anything the control plane can sign (its clock ran far ahead and came back), which makes every lease `lease_stale`: stop the daemon, run it, start the daemon. It walks to `nonce_file` from `/` without following a link, checks every directory with the daemon's own rules (it needs `run_as`), removes only a regular file, and refuses anything else with the reason. A running daemon keeps its state in memory and writes it again, so stop it first.

SystemAPI listen delivery is opt-in. Its agent forwards signed grants and reads apply receipts containing the daemon instance, table generation/hash, expiry and listener count. The grant socket accepts root or the daemon's own uid, and sinetd does not defend against a process with its own uid (it could replace `grant.sock` or rewrite the state file), so run the daemon as a dedicated system uid nothing else uses (not a uid container images share, such as 65532 when containers on the host use it as "nonroot"), and run the agent as root; the agent refuses to start as the daemon's uid. See `docs/listen-lease.md` and the companion SystemAPI `docs/sah-listen.md`.

## Postgres proxy

`bind = "public"` is the host's primary non-loopback address. It requires a non-empty allow list. An empty allow list denies every peer. `0.0.0.0` and `::` are rejected.

```toml
version = "sinetd/1"

[daemon]
source = "local"

[[service]]
name = "postgres"
bind = "public"
port = 5432
proto = "tcp"
backend = "proxy"
upstream = "127.0.0.1:5432"
tls = true
cert = "/etc/sinetd/certs/postgres.crt"
key = "/etc/sinetd/certs/postgres.key"
proxy_protocol = "v2"
allow = ["10.8.0.0/24"]
```

A proxy upstream is `127.0.0.1`, `::1`, or a socket under `upstream_root` (default `/run/sinetd/upstreams`). There is no DNS.

PROXY protocol v2 is written to the upstream. It is never parsed from the peer.

## Handoff limits

UDP proxy requests default to a five-second response deadline when `idle` is omitted; cancelling a service also closes its outstanding upstream sockets.

UDP `wait` peeks one datagram, applies the allow list to that peer, and then hands the socket to the child. Datagrams that arrive after the handoff are the child's, so a UDP exec service must set `idle` (`udp_idle_required`): the child ends when idle and the parent gates the next peer. A UDP allow list rests on the datagram's source address, which a sender can forge: it is a filter, not authentication.

TCP `wait` hands the listening socket to the child. The parent cannot see later accepts, so no allow list can apply to them: a TCP `wait` service is refused (`wait_allow`) unless its allow list already admits every peer that can reach the socket. Only nets of the bind address's family count: a non-loopback bind needs `0.0.0.0/0` for an IPv4 address (or `::ffff:0.0.0.0/96`, the same net) or `::/0` for an IPv6 one, and a loopback bind needs a net holding the bind address, for `127.0.0.1` all of `127.0.0.0/8`. With `tls = true` the parent accepts, gates and unwraps each connection itself, so a TLS `wait` service keeps its allow list and is not refused. Unix sockets cannot use `wait`, because the parent must accept to read the peer uid.

## Privilege model

Under sahinit the daemon runs as `65532:65532` with exactly `net_bind_service`, `setuid` and `setgid`. sahinit grants them as ambient capabilities, cuts the bounding set to them, sets `no_new_privs`, and installs its id filter: the daemon may switch only to its own ids or to the unit's `sandbox.setuid_to` and `setgid_to`, never to 0, and `setgroups` may only clear the list.

An exec child never runs as the daemon and never holds a capability:
- The child is forked with no id change and first runs the sinetd binary itself as a helper (`/proc/self/exe`). Until that exec it is the daemon's uid, which no service process can signal.
- The helper clears its groups, then sets its real, effective and saved gid, then uid, to the service's, on every thread of the process. The kernel keeps every capability across a change between two non-zero uids, so the helper would still hold all three.
- On one thread the helper then checks that its real, effective, saved and filesystem uid and gid are the service's and its group list is empty. It clears keepcaps, the ambient, inheritable, permitted and effective sets, sets `no_new_privs`, checks all of that again, marks every fd above 2 close-on-exec, and execs the service from that thread. The exec ends every other thread.
- The service starts with CapInh, CapPrm, CapEff and CapAmb 0, NoNewPrivs 1, the supervisor's id filter, and fds 0 to 2 only. CapBnd stays the daemon's (the three caps): cutting it needs `CAP_SETPCAP`. With every other set empty and `no_new_privs`, no exec regains a capability from it.
- A helper failure runs nothing and is logged with a code: `drop_failed` (wrong ids), `drop_denied` (`setgroups`, `setresgid` or `setresuid` refused with EPERM: the daemon lacks the capability, or the id is not in the unit's lists), `child_caps`, `child_fds`, `exec_not_found`, `exec_failed`, and `child_timeout` (no answer within 5 seconds; the helper is then killed).
- Why the ids change in the helper, not in the forked child: Go forks with a shared address space and the spawning thread waits, holding the lock every spawn needs, until the child execs. A child that turned the service's uid before that exec could be stopped by any process of that uid (`kill(-1, SIGSTOP)` from a compromised child), and then no service could spawn again. A process of the service's uid can still stop or kill a helper after its id change, which holds only that connection until `child_timeout`; it cannot trace it, since the id change makes the helper non-dumpable until its exec.

Identity rules, at `check`, load, start, reload and lease apply, never per connection:
- `drop_required`: an exec service with no user, or whose uid or gid is the daemon's. A signed row with uid `-` is one. The daemon's ids are `run_as` for `check`, and the running process for `run` and for leases.
- `root_refused`: uid or gid 0, for any service, local or signed.
- A proxy service has no child, so it needs no user.
- `[daemon] setuid_to = [...]` and `setgid_to = [...]` (1 to 64 ids each, not 0, `bad_ids` otherwise) mirror the unit's lists. When set, an exec service outside them is `id_unlisted`, so a signed table that the supervisor would refuse fails at apply, with that code in the receipt, instead of `drop_denied` at every connection. When not set, a mismatch shows only as `drop_denied`.

Operators must list their service ids in the unit: `units/sinetd.json` lists 70001 to 70004 as an example range. Mirror the same lists in `[daemon]`.

State a child must not touch lives in the daemon's state directory, `/run/sinetd`:

| Path | Owner | Mode |
| --- | --- | --- |
| `/run/sinetd` | `65532:65532` | `0700`, or `0711` when an upstream socket lives beneath it |
| `grant.sock`, `metrics.sock` | `65532` | `0600` |
| `nonces` | `65532` | `0600` |
| `sinetd.pid` (when `pid_file` points there) | `65532` | `0644` |
| `/etc/sinetd` | `root:root` | `0755`, keys as above |

At start sinetd checks the directory of `grant_socket` and `nonce_file` (fleet), of `pid_file`, and of a Unix metrics socket (`state_dir` otherwise). The directory must be owned by the daemon, a real directory, and not group- or other-writable. Every parent up to `/` must be owned by root or the daemon and not group- or other-writable, unless it is sticky as `/tmp` is. Symlinks in the parent path are resolved once at start, the resolved directories are the ones checked, and the daemon uses the resolved path from then on, so a link changed later redirects nothing. The directory itself must not be a link.

Who creates `/run/sinetd`: `/run` is a tmpfs, so it is gone after every boot, and under sahinit it must exist before the start (the sandbox helper opens every `read_write_paths` and `socket_paths` entry first, and the daemon cannot write `/run`). Run `sinetd setup-dirs --config /etc/sinetd/sinetd.toml` as root at boot; `units/sinetd-dirs.json` is a sahinit boot oneshot that does this, and `units/sinetd.json` `needs` it.
- It reads the config and takes the owner from `[daemon] run_as` (`run_as_required` without it; `root_refused` for uid or gid 0).
- It creates each directory the daemon checks at start: those of `grant_socket` and `nonce_file` (fleet), `pid_file` and a Unix metrics socket, and `upstream_root` when the file uses it (a local proxy with a Unix upstream, or `upstream_root` named in a fleet file). Each is owned by `run_as`, mode `0700`, or `0711` when `upstream_root` lies at or beneath it. A missing parent is created `root:root 0755`.
- It never follows a symlink: it opens every component from `/` with `O_NOFOLLOW` relative to the one before, creates with `mkdirat`, and sets owner and mode with `fchown` and `fchmod` on the opened directory.
- It applies the daemon's own rules, so the start-time check then passes as `run_as`. An existing directory that is a symlink, not a directory, owned by another uid, or group- or other-writable, and a parent that breaks the parent rule, is refused with what is wrong (`state_dir`, exit 1) and left as it is. A symlink anywhere on the path is refused, though the daemon itself resolves links above the state directory: use the resolved path. An existing directory that passes is left alone, so a second run changes nothing.
- `upstream_root` is the daemon's (`run_as`, `0711`), so an upstream server of another uid cannot create its socket in it. Root makes one subdirectory per upstream, owned by that server's uid (for example `install -d -o 5432 -g 5432 -m 0700 /run/sinetd/upstreams/db`), which the server reaches through the `0711` directories above it; the socket inside must be one the daemon can connect to. An existing state directory at or above `upstream_root` that is narrower than `0711` is refused with that reason, not changed.
- It reads only what it needs (`run_as`, `source`, the state paths, `upstream_root`, metrics, and whether a proxy names a Unix upstream), as strictly as `check`, but opens no key, certificate or control key and checks no command, so a key root cannot or need not read does not stop it.
- `--print` changes nothing; it prints each step (`create`, `ok` or `refuse`) and the equivalent `systemd-tmpfiles` lines. As another user than root it prints the same and exits 1 (`root_required`).

Without sahinit, tmpfiles does the same, for example `d /run/sinetd 0700 65532 65532 -` (`setup-dirs --print` prints the lines for a given config). Outside the sandbox (a lab), sinetd also creates a missing state directory mode `0700` itself. Either way the daemon refuses one with the wrong owner or mode.

A child has another uid, a gid that is not the daemon's and no groups, so it cannot connect to, rename or replace the grant socket, write the nonce or pid file, read a key, or signal the daemon.

Ending children. The daemon has no `CAP_KILL`, and a child runs as another uid, so a plain kill is refused. sinetd kills a child's process group from one locked thread whose effective uid alone is switched to the child's uid and then back. The real and saved uid stay the daemon's, so the child cannot signal or trace that thread. The capabilities are kept (the kernel clears them only when the effective uid leaves 0). sahinit's id filter allows the switch, since the id is one the unit lists. The idle timer, a removed or lapsed service, a reload and SIGTERM all end children this way. A failed kill is logged as `kill_failed`. The switch clears the process's dumpable flag; sinetd puts it back only after switching back, with kills serialised, so the daemon's `/proc` files stay the daemon's and never belong to a service's uid. A spawn does not clear it, since no id changes before the helper's exec. If the switch back ever fails, the daemon exits with status 1 (`code=kill_failed reason=euid_not_restored`) for the supervisor to restart it, rather than run on with a thread at a service's uid.

A daemon that is killed outright (SIGKILL, a crash) cannot end its children. `Pdeathsig` is not delivered across uids either. Without cgroups those children keep running and keep serving their connection, or their socket for a wait service. What bounds them under sahinit is the supervisor's cgroup kill when the unit stops or restarts.

`stderr = "log"` gives a child a pipe the daemon reads, never the daemon's own log fd. Each line becomes one `msg=stderr` record with the service and the child's pid. The child's text is a single quoted value, so a child cannot write a record of its own. Lines are cut at 512 bytes (`cut=true`), and at most 20 lines a second per child are logged, the rest counted in one `decision=suppressed` record.

`unix:` listeners admit only a peer whose uid is the daemon's. No child has it now, so outside the lab such a service could reach only a root daemon's root peers: it is refused at load (`unix_unreachable`) unless the daemon runs as root or the file is a lab. An explicit list of peer uids (never root or the daemon) is the later design.

`sinetd reload` as the daemon's uid needs the daemon's capabilities too. The kernel lets one process read another's `/proc/<pid>/exe` only if its permitted set covers the target's, and the daemon holds three caps. Without them, reload is `pid_mismatch`. Reload as root, which has `CAP_SYS_PTRACE` on a host, or restart the unit.

What remains:
- A child can do anything its own uid can: its own files, the network, any Unix socket that trusts its uid, and signals to its uid's processes.
- Every connection of one service runs as the same uid. Without Yama (`kernel.yama.ptrace_scope` at least 1), a compromised child can `PTRACE_ATTACH` or `pidfd_getfd` another connection's child of the same service. It can then read or inject that client's session, including the plaintext after TLS termination. **Hosts must set `kernel.yama.ptrace_scope` to 1 or more.** Per-connection uid pools are a possible later design.
- Services sharing a uid share fate the same way.
- A child can bind a loopback TCP port while that port's real upstream is down, and then receive the streams sinetd proxies to it. Prefer Unix upstreams under `upstream_root`, in a directory no service uid can write.
- A child inherits the daemon's Landlock domain. It can read `/etc/sinetd` except the keys, and `/usr`. sinetd does not narrow the domain further.
- Each connection execs the helper once more: a few milliseconds.

## Init

The steady-state supervisor is sahinit. `units/sinetd-dirs.json` is a boot oneshot that runs `sinetd setup-dirs` as root, with no sandbox: sahinit refuses a sandbox for a root unit (`sandbox_root`), and its capability allowlist has no `chown`, so the job cannot run as anyone else. It is limited to `pids_max` 16. `units/sinetd.json` `needs` it, so the daemon starts only after it has exited 0, and runs `/usr/local/sbin/sinetd` as uid 65532, with `net_bind_service`, `setuid` and `setgid` (and the `setuid_to`/`setgid_to` lists), `no_new_privs`, read-only `/etc/sinetd` and `/usr`, read-write `/run/sinetd`, and `socket_paths` `/run/sinetd`, so it can bind `grant.sock` and a Unix metrics socket there.

`socket_paths` needs sahinit with that field (branch `fix/landlock-make-sock`). A sahinit without it refuses the unit, since unknown fields fail. On `feat/unit-caps` alone, `read_write_paths` does not include creating sockets, so fleet mode would fail at start with `grant_path`. sahinit's `ctl reload` runs only a sash unit's `reload` entry, so it cannot reload this exec unit: reload sinetd with `sinetd reload` (SIGHUP). sahinit has no socket activation. sinetd binds its own sockets. The agent pushes listen grants to sinetd's socket.

Logs are one structured line per decision on stderr: service, peer, local, decision, backend, and for exec the exit status and duration. Payloads, keys, and tokens are not logged. Metrics, when configured, listen on loopback TCP or a mode 0600 Unix socket and speak Prometheus text. The metrics server answers one request per connection, at most 64 at once, and gives each 1 second to send its request and 1 to take the answer; a connection over the cap waits its turn instead of being closed. The mode 0600 Unix socket is the production setting: on loopback TCP any local user can hold the slots and delay a scrape, by about a second for every 64 connections queued ahead of it.

Reloads that change an existing address's backend, TLS mode/certificate paths, or wait mode return `restart_required` and preserve the running generation. In-place policy/command changes and certificate-content reloads remain supported.
