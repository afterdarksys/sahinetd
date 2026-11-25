# sinetd

sinetd is a small inetd for the SAH suite. One static process owns the listen sockets. A service is either `exec` (the accepted socket is the child's stdin, stdout, and stderr) or `proxy` (a byte bridge to a local upstream). TLS 1.3 is a wrap on either backend. There is no HTTP router, no builtin chargen, and no SSH.

The binary is `sinetd`. Configuration is one TOML file, schema `sinetd/1`, default path `/etc/sinetd/sinetd.toml`. Unknown fields fail.

## Commands

```text
sinetd check  [--config path]
sinetd run    [--config path]
sinetd reload [--config path] [--pid path]
sinetd debug  --service name --peer ip [--config path]
```

`check` exits 0 and prints nothing when the file is usable. It exits 1 on overlap, a missing binary, a bad certificate, or an allow list that does not parse. `run` refuses the same input. `reload` sends SIGHUP to the pid in `--pid`, or to `pid_file` from the config. A bad generation keeps the running one. The pid file must be a regular file, not a symlink, and not group- or other-writable. A non-root caller needs it owned by root or itself. Root accepts the file the daemon wrote as its own uid, but then the process must run as the file's owner (`pid_owner`). On Linux the process must run the same executable as `sinetd reload` (`pid_mismatch`), which root can check only with `CAP_SYS_PTRACE` (a host root has it; a default container does not), and the signal goes through a pidfd, so a reused pid is never signalled. After the binary is replaced by rename (an upgrade), the daemon still runs the old file, so `reload` from the new one is `pid_mismatch`: restart the unit instead, which is what loads the new code anyway. `debug` prints `accept` or `deny` for one peer against the file's allow list and does not bind.

Exit 1 is a failed check or run. Exit 2 is usage.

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

[[service]]
name = "git"
listen = "tcp/127.0.0.1:9418"
backend = "exec"
command = ["/usr/bin/git", "daemon", "--inetd", "--base-path=/srv/git"]
allow = ["127.0.0.0/8"]
```

The `user` field is Linux-only. On other kernels a requested uid is `drop_unsupported` and the child is not started. An empty user runs as the daemon uid.

Production exec paths have to live under `/usr`. The sahinit unit's Landlock read set is `/etc/sinetd` and `/usr`, so a child inherits that and cannot execute `/bin/cat`. `/bin/cat` is a lab example only when the sandbox is not applied.

## Fleet

`source = "fleet"` ignores the file's service list at runtime. The file still parses, so a typo fails `check`. The host id and the control public key are required. Without the key, start returns `not_enrolled`.

Grants arrive as one frame on the grant socket. See `docs/listen-lease.md`. A lease lives at most 300 seconds. The same table hash only extends the deadline. A lapsed lease closes the listeners and the process stays up. The next valid lease opens them. `source = "local"` is how the host keeps serving through that window.

Consumed lease nonces are kept in `[daemon] nonce_file` (default `/run/sinetd/nonces`) with their lease's expiry, written by temp file, fsync and rename before the lease takes effect, so a lease cannot be replayed after a restart. A daemon that starts without a readable, well-formed file is cold: it refuses a lease that expires within 300 seconds of its start (`lease_state_cold`), since an earlier instance may have taken it, and accepts one that expires later, so a fresh 300-second lease applies about a second after start and a 30-second lease waits about 270 seconds. `/run` is cleared at boot, so this happens after every reboot. A nonce that cannot be written refuses its lease (`lease_state`). `nonce_file` must live on a filesystem where no directory is world-writable: a local user who can fill that filesystem makes every grant fail with `lease_state` and the listeners lapse. Temp files a crash left beside it (`.nonces-*`) are removed at start. Changing `nonce_file` needs a restart. The path moves when the privilege model (batch P) settles where daemon state lives.

SystemAPI listen delivery is opt-in. Its agent forwards signed grants and reads apply receipts containing the daemon instance, table generation/hash, expiry and listener count. See `docs/listen-lease.md` and the companion SystemAPI `docs/sah-listen.md`.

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

## Init

The steady-state supervisor is sahinit. `units/sinetd.json` runs `/usr/local/sbin/sinetd` as uid 65532, with `net_bind_service`, `no_new_privs`, read-only `/etc/sinetd` and `/usr`, and read-write `/run/sinetd`. sahinit's `ctl reload` runs only a sash unit's `reload` entry, so it cannot reload this exec unit: reload sinetd with `sinetd reload` (SIGHUP). sahinit has no socket activation. sinetd binds its own sockets. The agent pushes listen grants to sinetd's socket.

Logs are one structured line per decision on stderr: service, peer, local, decision, backend, and for exec the exit status and duration. Payloads, keys, and tokens are not logged. Metrics, when configured, listen on loopback TCP or a mode 0600 Unix socket and speak Prometheus text. The metrics server answers one request per connection, at most 64 at once, and gives each 1 second to send its request and 1 to take the answer; a connection over the cap waits its turn instead of being closed. The mode 0600 Unix socket is the production setting: on loopback TCP any local user can hold the slots and delay a scrape, by about a second for every 64 connections queued ahead of it.

Reloads that change an existing address's backend, TLS mode/certificate paths, or wait mode return `restart_required` and preserve the running generation. In-place policy/command changes and certificate-content reloads remain supported.
