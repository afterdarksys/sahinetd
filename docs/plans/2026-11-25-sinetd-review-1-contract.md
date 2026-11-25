# sinetd review 1: contract

2026-11-25. Branch `fix/review-1`, from `main` at `a8b29fe`.

This contract fixes what the first adversarial review of `a8b29fe` found, and three integration points raised before that review. The review was read-only and rated the code MEDIUM-HIGH: 2 high, 3 medium, 4 low and 1 info finding.

Each finding is marked (reproduced) when a probe test showed it, or (inferred) when it was read from the code. The reviewer's probe tests are in the session scratchpad (`sinetd-review/internal/serve/probe_test.go`, `race_test.go`). Here they become regression tests that assert, instead of logging.

The usual loop applies: build as local commits, adversarial review, fix, verify (vet, tests, `-race`, no AI attribution), then ask Ryan before any push.

## Status

| Batch | Contents | State |
| --- | --- | --- |
| A | H2, M3, M4, L6 to L9, I10, the untested checks | built on this branch |
| P | H1, the privilege model, with points 1 and 2 below | built on `fix/privilege-model` (decision: option (a)); see "Batch P" |
| B | M5 (signed order and restart replay), with point 3 | built on `feat/lease-seq` (from `fix/privilege-model`) with systemapi.io `feat/sinetd-listen`; see "Batch B" |
| A, recheck | R1 to R4, the nonce hardening (H), the smaller notes | built on this branch |

## Decision for Ryan (decided: option (a), capabilities from the supervisor)

H1 and point 1 are one decision: how sinetd gets its privileges under sahinit.

Under the shipped unit (`units/sinetd.json`), sinetd runs as uid 65532 and asks sahinit's sandbox for `net_bind_service`. Two things follow from that:
- sahinit fails a non-root unit that asks for caps (`sandbox_cap`, sahinit `docs/reference/units.md`), so the unit does not start at all.
- If it did start, uid 65532 has no `CAP_SETUID` or `CAP_SETGID`. No exec child could ever drop to another user, so every child would run as the daemon.

The options:
- **(a) Ambient caps in sahinit.** sahinit's sandbox gains ambient caps for non-root units, covering `net_bind_service`, `setuid` and `setgid`. That is a sahinit sandbox batch, and it is security work.
  - Even then, a child that inherited the caps could undo the drop. The child must lose every cap at the drop: clear the ambient set, the bounding set and `keepcaps`.
- **(b) Ports at or above 1024 only, and no user drop.** Every exec child runs as the daemon uid. This is only safe together with the `drop_required` rule below, which would then refuse every exec service. So (b) means proxy backends only.
- **(c) Start as root, bind every socket, then drop to 65532.** This needs a privileged pre-phase in sinetd. It also means a reload that adds a port below 1024 needs a restart (`restart_required`).

Recommendation: **(a)**. It keeps sinetd a single unprivileged process with three named caps and no root phase. Whichever option is chosen, these hold:
- **`drop_required`.** An exec service whose effective uid would equal the daemon's uid is refused at check and at apply.
- **Paths a child cannot write.** The grant socket, the metrics socket and the pid file live where an exec child cannot write: a root-owned directory, or one owned by the daemon with no write for the child's uid. `/run/sinetd` stays `0750 root:sinetd` with files the daemon creates, and children never run as the daemon. (As built, batch P: `/run/sinetd` is owned by the daemon, mode `0700` or `0711`: the daemon cannot create files in a root-owned `0750` directory.)
- **Private keys.** TLS private keys are readable only by the daemon (L8).

## Findings and fixes

### H1 (inferred): exec children run as the daemon. Batch P.

Where: `units/sinetd.json:9-14`, `serve/cred_linux.go:18-26`, `serve/grant.go:78`, `serve/serve.go:949`.

What a compromised child can reach today:
- every TLS private key: `perm.go:37-43` only rejects write bits;
- the grant socket:
  - the peer-uid check accepts the daemon uid;
  - the child can rename `grant.sock` and bind its own, then relay, withhold or reorder grants and forge `ok:true` receipts;
  - the agent's `--listen-uid` pin still matches, because the uid is the same;
- every `unix:` service;
- signals to the daemon (SIGKILL also clears the nonce cache);
- the pid file and the upstream sockets.

Built: see "Batch P" below for what was built and how it departs from this plan. The plan was:
- the privilege model above;
- `drop_required`;
- the grant, metrics and pid paths move out of the child's reach;
- the unit file matches the chosen option.

Tests:
- an exec service with uid equal to the daemon's is `drop_required` at `check`, at `run` and at a signed table apply;
- a child cannot open the grant socket's directory for writing;
- on Linux, a child that was dropped has empty ambient, permitted and effective sets.

### H2 (reproduced: 31 of 600 children): TLS socketpair fds leak into concurrent forks

Where: `serve/exec.go:274-279`. The TLS exec socketpair is created without CLOEXEC, and CLOEXEC is set afterwards without `syscall.ForkLock`. A fork in between inherits both plaintext ends of another client's TLS session.

Fix:
- **Linux:** `unix.Socketpair(AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC, 0)`.
- **Other systems:** hold `syscall.ForkLock.RLock()` around the socketpair call and both `CloseOnExec` calls.

Test: the reviewer's `TestProbeTLSSocketpairLeak`, asserting that every child sees exactly its own fd set (fds 0 to 2, plus the runtime's own fds where the platform has them). It runs on Linux.

### M3 (reproduced): one accept error ends a loop for good

Where:
- `serve/serve.go:923-933`, the service accept loop;
- `serve/grant.go:46-52`, the grant loop;
- `serve/serve.go:1035-1038`, the metrics server.

What happens: an `EMFILE`, `ENFILE` or `ENOBUFS` from accept ends the loop while the socket stays bound. If the grant loop dies, fleet listeners lapse within 300 s and never reopen, and the process stays up. The metrics server has no `IdleTimeout` and no connection cap.

Fix:
- **Accept loops:** a non-timeout, non-closed accept error is logged as a counter, then the loop backs off (5 ms doubling to 1 s, reset on success) and continues. Only `net.ErrClosed` or a done ctx ends a loop.
- **Metrics:** the server gets `ReadHeaderTimeout` 5 s, `IdleTimeout` 30 s, `MaxHeaderBytes` 8 KiB, and a listener limited to 16 concurrent connections. The recheck changed this (R4 below).

Tests:
- the reviewer's `TestProbeAcceptEMFILE`, asserting that the service answers after the fd pressure clears;
- the same for the grant loop, through a fake listener that returns `EMFILE` once;
- metrics refuses a 17th concurrent connection.

### M4 (reproduced): wait services ignore the allow list

Where:
- `serve/exec.go:25-65`: TCP wait only checks that `Nets` is non-empty;
- `exec.go:150-167`: UDP checks only the first peeked datagram;
- `lease/table.go`: signed tables accept `wait=1`.

What happens: `bind=public` with `wait` and `allow=[10.8.0.0/24]` passes `check` and is open to the internet. `debug` says deny for peers that are in fact served.

Fix, at config load, in `check`, and in the signed table's validation alike:
- **TCP `wait`** is refused (`wait_allow`) unless `allow` already admits every peer that can reach the socket: a `/0`, or for a loopback bind a net holding the loopback address. A wait child accepts for itself, so the allow list cannot apply. The recheck made this family-aware and exempted TLS (R3 below).
- **UDP exec** must set `idle` (`udp_idle_required`), so a child ends and the parent gates the next peer again.
- **One rule for both sources.** The rule is in `allowRule`, which config load and `Materialize` (signed tables) share.
- **`debug` is unchanged.** With the rule in place, its answer for TCP wait is true. Its UDP answer is the first datagram's, as the README states.
- **README:** a UDP allow list is not authentication (L9).

Tests:
- the reviewer's `TestProbeWaitIgnoresAllow` becomes a config refusal test;
- the table parser refuses the same rows;
- `debug` output for both kinds.

### M5 (reproduced): lease order is not enforced. Batch B.

Where: `serve/serve.go:573-596`, `lease/lease.go:186-218`.

What happens:
- an earlier-issued lease delivered later is accepted, and rolls the table back;
- a same-table renewal with a shorter expiry shortens the deadline;
- the nonce cache is memory-only, so after a restart everything signed in the last 300 s replays.

**Why it is not fixed locally.** In the rollback probe, the stale lease has the *later* expiry, so a local high-water mark on `expires_unix` cannot tell the two leases apart. The same mark would also refuse a control plane that legitimately renews with a shorter ttl (systemapi lets the caller choose 30 to 300 s). Only a signed order fixes it.

**Batch B:**
- The canonical lease gains a per-host monotonic `seq` issued by the control plane, signed with the rest. sinetd refuses a `seq` at or below its high-water mark (`lease_stale`).
- The high-water mark is persisted in the daemon's state file (temp file, fsync, rename, directory fsync). A missing or unreadable file means the daemon waits out the 300 s lease window before it applies any fleet lease (`lease_state_cold`). Restart replay itself is already closed by the persisted nonces (H below); batch B adds the order.
- This changes the listen vector in both repositories. It is built on systemapi.io `feat/sinetd-listen` (point 3) together with sinetd. The state file's location depends on the H1 decision, which settles where a child cannot write.

Tests: the reviewer's `TestProbeRollback` and `TestProbeRenewShortens` assert refusal. A restart test replays a lease and sees it refused.

### L6 (reproduced): sahinit's ready fd leaks into every exec child

Where: `serve/ready.go:23-24`.

Fix: write the ready byte, then close the fd. If it must stay open, set CLOEXEC before the first child can fork.

Test: the reviewer's `TestProbeReadyFDLeak`, asserting the fd is absent from the child.

### L7 (inferred): reload trusts the pid file, and WritePID follows symlinks

Where: `cmd/sinetd/main.go:182-192`, `serve/serve.go:662-671`.

Fix:
- **WritePID** writes a temp file with `O_CREAT|O_EXCL|O_NOFOLLOW` 0644, then renames it into place.
- **reload** reads the pid file with `ReadTrusted`: `O_NOFOLLOW`, a regular file owned by root or the effective uid, not group- or other-writable. On Linux, `/proc/<pid>/exe` must be the same file as `/proc/self/exe` (`os.SameFile`), otherwise `pid_mismatch`. So reload must run from the same installed binary as the daemon. The recheck changed this for root (R1 below).

Tests: a symlinked pid file is refused, and a pid that is not sinetd is refused (Linux).

### L8 (inferred): world-readable private keys are accepted

Where: `config/perm.go:37`.

Fix: a private key with `mode&0o044 != 0` is refused (`key_perm`). Certificates and CAs keep the current rule. The recheck replaced this rule (R2 below).

Test: modes 0644 and 0640 are refused for a key, and 0600 is accepted.

### L9 (inferred): UDP allow lists rest on a spoofable source address, and every datagram is logged

Where: `serve/proxy.go:52-59`, `exec.go:150-156`, `log.go:69`.

Fix:
- decision log lines for UDP denials are rate-limited per service: the first is logged, then at most one line a second with a count;
- the README says a UDP allow list is not authentication.

Test: 1000 denied datagrams produce a bounded number of log lines.

### I10: signed rows may carry uid 0 and any absolute command

Where: `lease/table.go:401,494`, `config/fleet.go:55`.

Fix:
- `Materialize` refuses uid 0 and gid 0 (`root_refused`).
- The command path is left to the sandbox: under sahinit's Landlock read set only `/usr` executes. A signed path rule would need a configurable root, and is not added here.

Test: rows with uid 0 and with gid 0 are refused.

### Untested checks: each gets a test that fails when the check is removed

| Check | Where |
| --- | --- |
| socket-level peer uid in `oneGrant` | `grant.go:78` |
| fleet cert, key and CA hash pinning | `fleet.go:153` |
| `DisallowUnknownFields` on grant frames | |
| the `unix`+`wait` rejection | |
| a public bind needs an allow list (table rule) | |
| the `../` check in `underRoot` | |
| `RequireAndVerifyClientCert` | `tls.go:36` |

## Recheck of batch A

A second read of this branch at `c2c2014` found four problems and eight checks no test would miss (the surviving mutations N3c, N3d, N3e, N6, N6b, N6c, N7c, N8b). Each fix below has a regression test, and each listed mutation now fails a test.

### R1 (medium, regression): root cannot run `sinetd reload`

The daemon writes its pid file as 65532, and `ReadTrusted` wants the owner to be root or the caller, so root got `config_perm`.

Fix (`config.ReadOwned`, `cmd/sinetd/pid_*.go`):
- The pid file is still opened with `O_NOFOLLOW`, must be regular, and must not be group- or other-writable.
- A non-root caller keeps the old rule: owner root or the caller.
- Root accepts any owner, and `ReadOwned` returns it. Every uid of the process (real, effective, saved, fs, from `/proc/<pid>/status`) must then be that owner, or `pid_owner`. A root-owned pid file naming a 65532 process is `pid_owner` too. So the file's owner vouches only for its own process, which it could signal anyway.
- On Linux the pid is opened with `pidfd_open` first, then the owner and same-program checks run against `/proc/<pid>`, then the signal goes through `pidfd_send_signal`. A pid that exits and is reused after `pidfd_open` gets `ESRCH`, not a signal. A kernel without pidfds is `pidfd_unsupported`.
- **Decision:** root reading another uid's `/proc/<pid>/exe` needs `CAP_SYS_PTRACE`. Root on a host has it. A default Docker container drops it, and there reload fails closed with `pid_mismatch`. No ptrace-free check of the executable exists, so this is documented, not worked around.
- macOS reads the process's real and effective uid with `sysctl kern.proc.pid`. It has no pidfd and no same-program check, so a pid reused between the check and `kill` is not detected there; the owner check bounds it to the owner's own processes. Other systems refuse a root caller a pid file it does not own.

Tests (`cmd/sinetd/pid_test.go`):
- `TestRootReloadsDaemonAs65532` (Linux root): a copy of the test binary runs as 65532 and writes its pid file. 65534 gets `config_perm`. Root gets `pid_owner` once the file is owned by 65534, and again by root, and `config_perm` when it is mode 0664; the daemon is still running after each. Root then reloads it, and so does 65532. Without `CAP_SYS_PTRACE` the test checks that root gets `pid_mismatch` and skips the success path.
- `TestReloadRefusesUntrustedPIDFile` (all systems): the pid names a live helper that exits on SIGHUP. A symlink must be `config_symlink` and modes 0664, 0646 and 0666 must be `config_perm`, with the helper still running. A plain `os.ReadFile` would signal it (N8b).

### R2 (medium, regression): no key layout passes both `check` as root and `run` as 65532

L8's `mode&0o044` refused `root:65532 0640`, the layout that worked before. `root:root 0600` passed `check` as root, but the daemon got `EACCES`. `65532:65532 0600` passed the daemon, but `check` as root got `config_perm`.

**Decision: `[daemon] run_as = "uid:gid"`.** `check` cannot know the daemon's identity, and the unit file is not something sinetd reads. Guessing from the key's group (accept a root-owned group-readable key whose group is not 0) would let `check` approve a key for a group the daemon is not in. So the config says it:
- `run_as` is decimal `uid:gid`. Anything else is `bad_run_as`.
- `run` (and a reload) refuses a process whose euid or egid is not `run_as`: `run_as_mismatch`. So the identity `check` assumed is the one that runs.
- Without `run_as`, keys are judged as the calling process. That is the old behaviour for a daemon, and for `check` it speaks for a daemon that runs as the caller.

The key rule (`readSecretAs`), for a daemon `uid:gid`:
- other-read is always `key_perm`;
- owned by `uid`: owner-readable and not group-readable, or `key_perm`;
- owned by root: group-readable, with group `gid`, and `gid` not 0, or `key_perm`;
- any other owner: `config_perm`.

`check` reads with `run_as`, and the listener (`ServerTLS`) and signed rows (`loadFleetCerts`) read as the process, which `run_as_mismatch` makes the same identity. A key the daemon could read only through a supplementary group is refused, which is the fail-closed side. Not covered: a key directory the daemon cannot search still passes `check` as root.

Tests (`internal/config/secret_test.go`, `secret_linux_test.go`):
- `TestKeyLayoutsMatchDaemon` (Linux root): 16 layouts, each loaded by `check` as root with `run_as = "65532:65532"` and by a copy of the test binary running as 65532 doing what `run` does. Each layout is accepted by both or by neither. Accepted: `root:65532` 0640, 0440 and 0040, and `65532:65532` 0600 and 0400.
- `TestKeyCallSitesReadSecret`: a key mode 0644 is refused by `Load` (N3e), `ServerTLS` (N3c) and `loadFleetCerts` (N3d), and mode 0600 is accepted by all three.
- `TestRunAs`, `TestReadSecretAsOwner`, and `TestStartGuards` for `run_as_mismatch` at start.

### R3 (low-medium, fail-open): `wait_allow` passed `::/0` on an IPv4 bind

`admitsAll` took any zero-length prefix, whatever its family. A wait service with `allow = ["::/0"]` on an IPv4 bind served everyone, while the same nowait service denied every IPv4 peer. On `127.0.0.1` it passed through the loopback branch, since `::/0` holds `::1`.

Fix (`config.admitsAll`, the rule `allowRule` applies to config files and to `Materialize` alike):
- only a net of the bind address's family counts;
- a non-loopback bind needs a /0 of that family;
- a loopback bind needs a net holding the bind address, and for IPv4 a prefix of at most 8, since any `127/8` source can reach a `127.0.0.1` socket. `127.0.0.1/32` on a `127.0.0.1` wait service is now `wait_allow`;
- an IPv4-mapped net (`::ffff:a.b.c.d/96` and longer) is IPv4, as `net.IPNet.Contains` treats it, so `::ffff:0.0.0.0/96` is `0.0.0.0/0`;
- a service with no parsable bind address admits nothing.

**Decision: TCP wait with TLS is allowed again.** With TLS the dispatcher runs the normal accept loop (`serveSlot`: wait goes to the child only when there is no TLS config), so the parent gates each peer before the handshake. Refusing it as `wait_allow` refused a config that does enforce its list. `TestTLSWaitAppliesAllow` shows a peer outside the list gets nothing and one inside is served.

Tests:
- `TestWaitAllowRule`: the old `::/0` case is flipped. New cases: IPv4 bind with `::/0`, IPv6 bind with `0.0.0.0/0` and with `::ffff:0.0.0.0/96`, loopback v4 with `::/0` and `::1/128`, loopback v6 with `0.0.0.0/0` and `127.0.0.0/8`, `127.0.0.1/32` on a v4 loopback, `::ffff:0.0.0.0/96` on an IPv4 bind (accepted) and `::ffff:10.0.0.0/104` (refused), public binds with `10.0.0.0/8` (N7b), `127.0.0.0/8` and `203.0.0.0/8`, a /8 that holds the bind address, which fails if the `!nonLoop &&` guard is dropped (N7c).
- `TestWaitAllowBothSources`: the same answers from a config file (public and `127.0.0.1` binds) and from a signed row, and TLS wait loads.

### R4 (low): a local user could lock the scraper out of metrics

`capListener` closed every connection over 16, and each held connection lived 30 s (`IdleTimeout`), so 16 idle connections refused every scrape.

Fix (`serve/listen.go`, `serve.metricsServer`):
- `capListener.Accept` waits for a free slot before it accepts. A connection over the cap stays in the kernel's accept queue, in order, and is served when a slot frees. `Close` ends an `Accept` that is waiting.
- Keep-alives are off, so a slot holds one request.
- `ReadTimeout` covers the whole request, headers included, and `WriteTimeout` the answer (5 s each, then 1 s after the second recheck). `ReadHeaderTimeout` and `IdleTimeout` are dropped: `ReadTimeout` already bounds headers, and with keep-alives off there is no idle time. So the old mutation N6b (dropping `IdleTimeout`) no longer exists.
- `MaxHeaderBytes` stays 8 KiB.
- README: on loopback TCP a local user can still delay a scrape by the timeouts; only the mode 0600 Unix socket is lockout-proof.
- **Second recheck, item 3.** 96 queued connections trickling header bytes delayed a scrape 30 s, since the queue drained 16 per 5 s. The timeouts are now 1 s and the cap 64, so the same queue costs about a second. The README names the mode 0600 Unix socket as the production setting; on loopback TCP a local user can still delay a scrape. `TestMetricsTricklersDelayLittle` runs 96 tricklers against the production limits and requires the scrape within 3 s.

Tests:
- `TestMetricsScraperOutlastsIdleHolders`: 16 idle connections hold every slot; a scrape with a short client timeout fails (N6, the cap), a scrape that waits is answered once the idle connections time out, and the server has closed every idle connection (`ReadTimeout`).
- `TestMetricsServerLimits`: the response says `Connection: close`, a 32 KiB header is 431 (N6c), and the server's read, write and header limits are the configured ones. No test drives `WriteTimeout` itself: the metrics page fits in a socket buffer, so a client that never reads cannot stall the write.
- `TestCapListener`: a connection over the cap is neither accepted nor closed until a slot frees, then it is the one accepted.

### H (hardening): consumed nonces survive a restart

The nonce cache was memory only, so a restarted daemon accepted any lease signed in the last 300 s again. This closes that replay. It does not order leases: a stale lease with an unused nonce is still accepted until batch B's signed `seq`, and no expiry high-water mark is added.

What it does (`lease/nonces.go`, `serve.loadNonces`, `serve.writeNonceState`):
- **Where.** `[daemon] nonce_file`, default `/run/sinetd/nonces`. Where daemon state lives is undecided until batch P, so the path is a config field and its default moves with that decision. Changing it on reload is `restart_required`.
- **What.** Each consumed nonce with its lease's expiry: a `sinetd-nonces/1` header, then one `<32 hex> <expiry>` line per nonce, sorted.
- **When.** After the lease verifies and is not expired, and before it is parsed or applied, the nonce is consumed and the whole set is written: a fresh 0600 temp file in the same directory, fsync, rename over `nonce_file`, directory fsync. A failed write refuses the lease (`lease_state`), and the lease opens nothing.
- **Pruning.** A nonce whose lease expired more than the 30 s verifier skew ago is dropped, at load and at each write. The daemon refuses a lease at or past its expiry, so a pruned nonce can never apply again; the margin covers a small backward clock step.
- **Bounds.** At most 4096 unexpired nonces (`lease_state_full` past that, and the nonce is not consumed). That is more than 13 leases a second for 300 s; a control plane that signs faster is not one sinetd serves. The file is at most about 212 KiB.
- **Strict parse.** The file is read with `ReadTrusted` (no symlink, owner root or the daemon, not group- or other-writable). A wrong header, a malformed, empty or duplicate line, no final newline, too many lines, or an expiry later than now plus 330 s is `lease_state_bad`, and nothing is loaded.

**Decision: a missing or unreadable file is fail-closed** (rule changed by the second recheck, item 1). The daemon starts cold with floor `startUnix + MaxTTL`, where `startUnix` is `now().Unix()` taken in `loadNonces` at start. While cold, a lease expiring at or before the floor is `lease_state_cold`, refused before its nonce is spent; a lease expiring after it applies.

Why that is safe, checked against `lease.Verify`: an earlier instance consumed any replayable lease at some wall time `t0 <= start`. `Verify` refuses `expires_unix > floor(t0) + MaxTTL` (its only upper bound; the 30 s `Skew` only lets an expiry lie in the past, and `applyGrant` then refuses `expires_unix <= now` anyway), and `floor(t0) <= floor(start) = startUnix`, in integer seconds. So a lease expiring after `startUnix + MaxTTL` cannot have been consumed before. The bounds matched the proposed rule, so the inequality is used as proposed: refuse `expires_unix <= startUnix + 300`. Assumptions: the wall clock did not step back between `t0` and start (the same clock lease expiry uses), and the earlier instance ran this verifier with `MaxTTL` 300 s.

While cold, nonces are kept in memory only and the file is left missing or malformed, so a restart is cold again with a later floor, which covers every lease this instance took. The first lease applied once `now >= floor` writes the full set: by then every lease an earlier instance took has `expires_unix <= floor <= now` and is refused as expired. From that first write the daemon is warm, and the latch holds: every later nonce is written too.

**Correction (third recheck).** Commit `81b7f59` dropped a step that cleared the floor once warm, calling it an equivalent mutation (C7). It was not. If the wall clock stepped back below the floor after the first write, writes stopped: a lease consumed then stayed in memory only, a restart found a valid file without it and started warm, and the lease replayed. No clock step lies between that consumption and the restart, so this was inside the stated clock assumption. The fix is a separate `warm` latch, set after the first successful write, that keeps every later nonce written. The reviewer's fix cleared `coldFloor` instead; the latch is used because it leaves the floor in force, so after such a step a lease at or below the floor is still refused rather than accepted with no record of the earlier instance's nonces. `TestNonceWarmLatchSurvivesClockStepBack` reproduces the scenario and fails without the latch.

Effect: a fresh 300 s lease applies about a second after start (at `now = start`, `Verify` allows at most `start + 300`, which is the floor); a 30 s lease waits about 270 s. The alternative, treating a missing file as empty, would reopen exactly the replay this closes whenever the file is lost, so it was not taken. No legitimate lease is judged a replay: a cold refusal is about timing, and a later-expiring lease applies.

Not covered: a writer with the daemon's uid can truncate the file and replay; deleting it only makes the daemon cold. Since batch P no exec child runs as the daemon's uid, and the state directory is checked at start (`state_dir`), so only the daemon itself or root can.

**Filesystem exhaustion (second recheck, item 4).** Every grant writes the state, so a local user who can fill the filesystem holding `nonce_file` (for example through a world-writable directory on the same tmpfs) makes every grant fail with `lease_state`, and the listeners lapse. That fails closed but is new. Done now: the README and this contract require `nonce_file` on a filesystem with no world-writable directory, and `removeStaleTemps` deletes crash-left `.nonces-*` temp files at start: one directory, opened `O_NOFOLLOW`, at most 256 entries read, only regular files this uid owns, unlinked relative to the directory fd. Not done: preallocated A/B state files written in place, which would make a grant need no new blocks. That is a possible later hardening. Limits of the cleanup (third recheck): only the first 256 directory entries are scanned, so leftovers beyond them stay until a later start; a symlinked state directory, or a temp file another uid owns, is left alone; and a second instance starting while the first is still running can delete the first one's in-flight temp file, whose grant then fails closed (`lease_state`).

Tests:
- `lease/nonces_test.go`: the state round-trips and a restored nonce is replay; pruning at the skew margin, on write and on load; 18 malformed texts are `lease_state_bad` and load nothing; 4097 lines are refused; the cap is `lease_state_full`, the refused nonce is usable once room frees, and the fullest state fits `MaxNonceState` and loads.
- `serve/nonce_test.go`: a lease applied, the daemon restarted, the same lease is replay and opens nothing, a fresh one applies, and the file is 0600; a missing, malformed, group- or other-writable, or symlinked file is cold: a lease expiring at the floor is refused and spends no nonce, one expiring a second later applies (memory only, the file untouched), a lease from before a restart replayed while cold is refused, and at the floor the nonce is written and the daemon is warm; crash-left `.nonces-*` temp files are removed at start, but not symlinks, directories or other names, and the scan is bounded; a nonce that cannot be written refuses its lease and opens nothing; a changed `nonce_file` on reload is `restart_required`.

### Smaller recheck notes

- **The refusal limiter lost its count when a flood stopped.** Fixed: the sweep loop (every 200 ms) logs a `decision=suppressed` line with the count for any service whose last refusal line is at least a second old, and that line counts as the service's line. `TestDenyLogFlushesStoppedFlood`.
- **TCP wait with TLS was `wait_allow`.** Decided under R3: allowed again, since that path gates every connection.
- **`reload` is `pid_mismatch` after the binary is replaced by rename.** Declined, documented in the README. Comparing device and inode is what `os.SameFile` already does; the running daemon's executable is the old, unlinked inode, and no check can tell an upgrade from a different program without trusting a path. A reload would not load the new code either: restart the unit.
- **No macOS test for the `ForkLock` path in `pair_other.go`.** Added `TestStreamPairUnderForkLock` (non-Linux): with the fork lock held for writing, `streamPair` does not return, and once released both ends are close-on-exec.
- Not changed, noted: `TestTLSExecSocketpairDoesNotLeak` (Linux, from H2) dials with `InsecureSkipVerify` against its self-signed test certificate, which SECURITY-RULES rule 5 forbids even in tests. It should pin the test CA, as `TestTLS` does.

### Second recheck: accepted limits

Recorded, not changed:
- **`check` as root can accept a file the daemon cannot read.** `run_as` covers private keys only. A certificate, client CA or the config itself that the daemon cannot read still passes `check` as root; `run` then refuses at start, so it fails closed, but late.
- **A symlinked parent directory of a key is accepted.** `O_NOFOLLOW` covers the last path component only. Keys live under root-owned `/etc/sinetd`, so only root can plant such a link.
- **Mutations accepted as hard to test:**
  - R1b (check only the first uid in `/proc/<pid>/status`): a test needs a sinetd process whose real, saved or fs uid differs from its effective uid, which the daemon never is; building one means a helper that half-drops its own uids, for a case the owner check already refuses through the effective uid.
  - R1c (signal with `kill` instead of the pidfd): the difference only shows when the pid exits and is reused between the checks and the signal, a race no test can reach on demand.
  - H3 and H4 (skip the file and directory fsync): the difference only shows after a power loss or kernel crash, not after a process exit, and `/run` is a tmpfs where fsync is a no-op.

## Batch P: the privilege model (H1), as built

Branch `fix/privilege-model`, from `fix/review-1` at `b42443d`. Ryan chose option (a): capabilities from the supervisor, and sinetd refuses any exec service that would run as the daemon's own uid. The supervisor side is sahinit `feat/unit-caps` (`docs/design/unit-caps-1.md`).

### What the kernel does (verified)

Experiment, 2026-11-25, privileged `golang:1.26` container, kernel 7.0.12-linuxkit, Go 1.26.11. A daemon was started as `65532:65532` by `setpriv` with `net_bind_service`, `setuid` and `setgid` in the inheritable and ambient sets, the bounding set cut to them, and `no_new_privs`, which is what sahinit gives it. Each child read its own `/proc/self/status`. Programs: session scratchpad `capexp/main.go`.

| Case | Child (uid 1000) |
| --- | --- |
| os/exec with `Credential` (setgroups, setgid, setuid) and empty `AmbientCaps` | CapInh, CapPrm, CapEff, CapAmb, CapBnd all `0x4c0`; `setresuid(0,0,0)` succeeds (no id filter in this experiment) |
| the same, the service binary carrying file caps `cap_setuid=ep` | CapPrm and CapEff `0x80`, CapAmb 0; `setresuid(0,0,0)` succeeds |
| the daemon first clears its own ambient and inheritable sets (the approach sahinit's units.md suggests), plain binary | all 0 except CapBnd `0x4c0` |
| the same, file-cap binary | CapPrm and CapEff `0x80`: under `no_new_privs` the kernel intersects the file's permitted set with the parent's, which still holds setuid |
| through the helper below, plain or file-cap binary | all 0 except CapBnd `0x4c0`; `setresuid(0,0,0)` is EPERM |

Consequences, matching capabilities(7): a change between two non-zero uids keeps every set; `AmbientCaps` empty only means Go raises nothing, it does not clear what the parent has; Go's fork child has no hook between setuid and exec. So clearing on the daemon alone is not enough, and the drop must happen in the child, after setuid and before the service's exec.

### Decisions

1. **Children hold no capabilities: a re-exec helper.** Every exec child on Linux is first the sinetd binary itself (`/proc/self/exe`, argv[1] `__sinetd_child`, `serve.ChildMain`, called first in `main`). os/exec does setgroups(0), setgid and setuid as before. The helper, on one locked thread: checks real, effective, saved and filesystem uid and gid against the service's and the group list empty (`drop_failed`), refuses 0 (`root_refused`), clears keepcaps and the ambient set, capsets permitted, effective and inheritable to 0, sets `no_new_privs`, checks every set again by capget and `PR_CAP_AMBIENT_IS_SET` for each capability up to the kernel's last (`child_caps`), marks every fd from 3 close-on-exec with `close_range` (fd by fd before Linux 5.11; `child_fds`), and execs the service from the same thread. A failure is written to fd 3, a pipe the daemon reads to end of file within 5 s; a successful exec closes it. Only known codes are passed on. The bounding set is left as the daemon's: cutting it needs `CAP_SETPCAP`, which the supervisor does not grant; with every other set empty and `no_new_privs`, no exec regains anything from it. The daemon keeps its own caps (binds low ports, drops the next child). Cost: one extra exec per connection (about 3.5 ms total per child under sahinit, measured).
2. **`drop_required`.** `config.DropRule` refuses an exec service with no user, or whose uid **or gid** is the daemon's (`drop_required`), and uid or gid 0 for any service (`root_refused`). It runs at the end of `buildService` for a local file (for `run_as`, or the caller without it), in `Materialize` for every signed row (a row with uid `-` is `drop_required`; the lab never applies to a signed table), and again in `applyContext` for whatever is applied, as the running process. So it fires at `check`, load, start, reload and lease apply, never per connection. A fleet file's own service list never runs and is not judged. A local `user` of root is now `root_refused` too (before, only signed rows were).
   - **Proxy services**: unaffected, they have no child; only `root_refused` applies to a proxy's (unused) user.
   - **Lab opt-out: `[daemon] lab_exec_as_daemon = true`**, local only. Without it, macOS (where any user is `drop_unsupported`) and a non-root Linux developer could run no exec service at all, and neither could this repository's tests. It lets an exec service without a user, or with the daemon's ids, run as the daemon. It is `lab_fleet` in fleet mode, `root_refused` when the daemon would be root, logged at warn at every start, and the listeners are degraded with reason `lab_exec_as_daemon` instead of `source_local`. On Linux such a child still passes through the helper.
3. **Target ids.** The supervisor's filter makes any id outside the unit's lists fail at setuid. Two things:
   - `drop_denied`: `cmd.Start` returning EPERM (setgroups, setgid or setuid refused) is logged with this code, per connection. This is the fallback that always works.
   - **Decision: an optional `[daemon] setuid_to` / `setgid_to` allow-list, mirroring the unit.** sinetd cannot read the unit file. When set (1 to 64 ids, unique, not 0 or the sentinel; `bad_ids`), an exec service outside it is `id_unlisted` at check, load and lease apply, so a signed table the supervisor would refuse is refused in its receipt instead of opening a listener whose every connection fails. It is optional because a wrong list only moves the failure: a list narrower than the unit refuses early, a wider one still ends in `drop_denied`. The README tells operators to set both.
   - uid and gid 0 are refused everywhere: signed rows (`root_refused`, I10), local files (new), `DropRule` itself, and the helper.
   - A decimal `user` (with a `group`) is now read without the user database: the shipped unit's Landlock domain cannot read `/etc/passwd`, so a local service with a name would fail `bad_user` under sahinit.
4. **State a child cannot touch.** Layout: `/run/sinetd` owned `65532:65532`, mode 0700 (0711 if an upstream socket lives beneath it), holding `grant.sock` 0600, `metrics.sock` 0600, `nonces` 0600 and the pid file 0644, all written by the daemon. `checkStateDir` runs at start for the directory of `grant_socket` and `nonce_file` (fleet), `pid_file` (`Run`) and a Unix metrics socket, replacing the old `MkdirAll(0755)`: the directory must be a real directory owned by the daemon with no group or other write; every parent up to `/` must be owned by root or the daemon with no group or other write unless sticky; a missing one is created 0700 (`state_dir`). The `nonce_file` default `/run/sinetd/nonces` is now final: it sits in that directory, and `/run` being cleared at boot is already handled by the cold start. A symlinked state directory is now refused at start rather than merely not followed by the temp cleanup.
   - **CLOEXEC audit.** Every fd the daemon holds is opened close-on-exec by Go (listeners, accepted conns, `File()` dups, pipes, the TLS socketpair since H2, the ready fd since L6). `TestDaemonFDsCloseOnExec` lists the test daemon's own `/proc/self/fd` with TCP, TLS, UDP and a Unix metrics socket open and requires FD_CLOEXEC on every fd above 2. The helper's `close_range` makes that a second line, not the only one.
   - **Landlock for children: not added.** Landlock only allows listing what stays reachable, and sinetd does not know what a service needs; under the shipped unit the child already inherits the daemon's domain (read `/etc/sinetd`, `/usr`, read-write `/run/sinetd`), and the ids and modes above keep it out of `/run/sinetd` and the keys. Recorded under "remains".
5. **Unit.** `units/sinetd.json`: caps `net_bind_service`, `setuid`, `setgid`, `setuid_to` and `setgid_to` `[70001, 70002, 70003, 70004]` (an example range; operators list their own), read-write `/run/sinetd` only (no `/` or `/proc`), uid and gid 65532, matching `run_as = "65532:65532"`.

### Verified against the supervisor

In a scratch clone of `sash-init-caps` at `76b9107` (the worktree untouched), in the privileged container:
- `sahinit plan --dir` on a directory holding only the new `units/sinetd.json`: exit 0, `cgroup_trusted sinetd.json`, `sinetd`.
- A scratch test calling sahinit's own `unit.Parse` and `sandbox.Launch` with that unit, the real `sinetd` binary from this branch at `/usr/local/sbin/sinetd`, `/run/sinetd` 0700 `65532:65532`, `ip_unprivileged_port_start` 1024, a local config with `run_as`, `setuid_to`/`setgid_to`, a pid file, keys in both layouts, and an exec probe (`/usr/local/libexec/sinetd-probe`, user and group 70001) on 127.0.0.1:900. Claim `no_new_privs,landlock_v5,caps,id_filter`; the daemon shows CapInh, CapPrm, CapEff, CapBnd and CapAmb `0x4c0`, NoNewPrivs 1, Seccomp 2. Two connections in a row; each child reports uid and gid 70001 (all four), no groups, permitted, effective, inheritable and ambient 0, bounding `0x4c0`, NoNewPrivs 1, Seccomp 2, inherited fds 0 to 2, and EACCES on writing the pid file, creating a file in `/run/sinetd`, reaching or renaming a socket there, reading either key, and `/proc/self/status`; EPERM on signalling the daemon, `setgroups([70001])`, and `setresuid` to a listed uid, to 65532 and to 0.
- **Found: fleet mode cannot start under the shipped unit.** sahinit's `read_write_paths` grant (`accessWrite` in `internal/sandbox/sandbox_linux.go`) handles but never grants `LANDLOCK_ACCESS_FS_MAKE_SOCK`, so binding `/run/sinetd/grant.sock` (and a Unix metrics socket) is EACCES: start fails with `grant_path`. This is a sahinit change, not sinetd's; until then fleet under sahinit does not work, before or after this batch.

### Tests

Linux, root, `internal/serve/priv_linux_test.go`:
- `TestPrivilegeModel` (for `/run` modes 0700 and 0711): the daemon, a copy of the test binary run through `setpriv` exactly as above, is checked to hold the three caps. Signed rows with uid `-`, uid 65532, gid 65532, uid 0, gid 0, and an id outside `setuid_to`/`setgid_to` come back `drop_required`, `root_refused` or `id_unlisted` in the receipt with no listener. A good row on a port below 1024 applies; two connections in a row each get a probe report: ids 70001, no groups, CapInh/CapPrm/CapEff/CapAmb 0, CapBnd `0x4c0`, NoNewPrivs 1, inherited fds exactly 0 to 2 though the daemon holds a deliberate non-close-on-exec dup, EACCES on renaming, removing or connecting to the grant socket, creating a file in the state directory, writing the pid or nonce file, reading the nonce file, connecting to the metrics socket and reading either key, EPERM on signal 0 and SIGTERM to the daemon (its parent) and on `setresuid` to 65532 and to 0. The daemon is alive and still holds its caps after.
- `TestPrivilegeLowPortNeedsCap`: with `ip_unprivileged_port_start` put back to 1024 (Docker sets 0; every privilege test does this), a daemon with `setuid` and `setgid` but not `net_bind_service` cannot apply the low-port row, so the low port in `TestPrivilegeModel` really rests on the cap.
- `TestPrivilegeDropDenied`: the daemon with `net_bind_service` only; the connection gets nothing and the log has `drop_denied`.
- `TestChildOfRootDaemon`: a root daemon without `no_new_privs` (no supervisor) still gives the child NoNewPrivs 1, no caps, no groups, fds 0 to 2.
- `TestChildHelperRefuses`: the helper run directly: wrong uid or gid, uid or gid 0, malformed argv, unknown groups mode, a leftover supplementary group, a missing program (`exec_not_found`), and a good call (empty status).
- `TestRunChildReportsHelperCode`, `TestDaemonFDsCloseOnExec`.

Portable: `TestDropRule` (every branch), `TestDropRuleAtLoad` (config with `run_as`: no user, daemon uid, daemon gid, uid 0, gid 0, root by name, decimal ids, the lists and their `bad_ids` rules, the lab, lab as root, a proxy), `TestLabRefusedInFleet`, `TestDropRuleAtMaterialize`, `TestCheckStateDir`, `TestStateDirAtEveryPath` (grant, nonce, metrics, pid), `TestDropRequiredAtApply` (a file built in code, a signed row, a signed row with the lab flag forced on).

Existing tests now use `lab_exec_as_daemon` (and user 65534 when run as root), sockets in a private directory under `/tmp` instead of `/tmp` itself, and a proxy row for fleet tables (an exec row needs a uid only Linux root can drop to). The symlinked-nonce-directory test now expects `state_dir` at start.

Mutations, each applied to a copy and run as root in the container (killed means a test failed):

| Mutation | Result |
| --- | --- |
| helper: skip the whole drop and its check (only `no_new_privs`) | killed (`TestPrivilegeModel`: `setuid_root` ok) |
| helper: skip capset | killed (the check refuses, `child_caps`, nothing runs) |
| helper: skip `no_new_privs` | killed (`TestChildOfRootDaemon`) |
| helper: skip `close_range` | killed (fds `0,1,2,3,4`) |
| helper: skip the id check / the root check / the groups check | killed (`TestChildHelperRefuses`) |
| daemon: ignore the helper's status | killed (`TestRunChildReportsHelperCode`) |
| daemon: no `drop_denied` mapping | killed (`TestPrivilegeDropDenied`) |
| daemon: exec the service directly, no helper | killed (`TestPrivilegeModel`: caps `0x4c0`, `setuid_daemon` ok) |
| `DropRule`: no `drop_required`, no uid check, no gid check, no lab-root check, no `id_unlisted`, no root check | killed (`TestDropRule`) |
| `DropRule` not called at load / in `Materialize` / in `applyContext` | killed (`TestDropRuleAtLoad`, `TestDropRuleAtMaterialize`, `TestDropRequiredAtApply`) |
| `Materialize` honours the lab flag | killed |
| no `lab_fleet` | killed |
| `parseIDs`: no duplicate, zero or length check | killed |
| grant socket chmod 0666 / nonce temp file 0644 | killed (`run_711`: `dial_grant`, `read_nonce` ok) |
| `checkStateDir`: no leaf mode check, no leaf owner check, no parent check, no parent owner check, no sticky exception, follow a final symlink, create 0755 | killed (`TestCheckStateDir`) |
| no state directory check at the grant socket, nonce file, pid file or metrics socket | killed (`TestStateDirAtEveryPath`) |

Survived, accepted as equivalent:
- **Skip the helper's re-check of the sets (`capsClear`).** Nothing reaches it with a set non-empty: the drop either succeeds or returns an error. The check is defence in depth.
- **Skip `PR_CAP_AMBIENT_CLEAR_ALL`.** The kernel lowers an ambient capability as soon as it leaves the permitted or inheritable set, which the capset does.
- **Skip the re-check of `no_new_privs`.** The prctl before it either sets the flag or fails.
- **Drop the `root_refused` in `buildService`.** On Linux `DropRule` refuses the same ids; on macOS it is killed (`drop_unsupported` comes first otherwise).

### What remains

- A child can do anything its own uid can: its files, the network, Unix sockets that trust its uid, signals to its uid's processes.
- Services sharing a uid share fate (signals, ptrace where Yama allows).
- Children inherit the daemon's Landlock domain and read `/etc/sinetd` (not the keys) and `/usr`; no narrower domain.
- CapBnd stays the daemon's three caps (needs `CAP_SETPCAP` to cut; harmless with the other sets empty and `no_new_privs`).
- `unix:` services admit only peers with the daemon's uid, which is now nobody but the daemon: refused at load since the recheck (P5, `unix_unreachable`).
- `checkStateDir` resolves symlinks in the parent path and checks the resolved directories; a directory that only holds such a link (for example `/var` for `/var/run`) is not checked.
- The helper needs `/proc` mounted for `/proc/self/exe` (verified to work inside sahinit's Landlock domain).
- sahinit's missing `MAKE_SOCK` right (above) blocked fleet mode under the unit; fixed by sahinit `fix/landlock-make-sock` (`socket_paths`, see "Recheck of batch P").
- The setpriv emulation does not install the id filter; the scratch sahinit run does, but is not a committed test.

### Departures from the brief

- `setuid_to`/`setgid_to` in `[daemon]` are optional, not required.
- The state directory check runs at start (`run`), not in `check`, which may run as root before the directory exists.
- Tests no longer use `/tmp` itself as a state directory (now refused), and fleet table fixtures are proxy rows.

## Recheck of batch P

The independent review of `a4ae63b` held the drop itself: under setpriv and under the real sahinit with its id filter no path gave a child the daemon's caps or uid, root, the keys or the grant socket. It found one regression and six smaller points. Each is fixed or recorded below; every fix has a test, and each listed mutation fails one.

### P1 (high, regression, reproduced): the daemon could not signal its children

The daemon is 65532 without `CAP_KILL` and a child is another uid, so every kill was EPERM, logged as `backend`, and `Pdeathsig` was never delivered either. Effects the reviewer reproduced: an idle child never died, so an allowed peer could exhaust `instances`; a UDP wait child kept answering peers outside the allow list after its idle time (undoing M4); a removed, reloaded, lapsed or withdrawn wait service kept serving from its old child; after SIGTERM the children were reparented and kept serving.

Fix (`serve/kill_linux.go`, `killGroup(pid, uid)`):
- **The switch.** A child of another uid is killed from one locked OS thread whose effective uid alone is switched to the child's, by a raw `setresuid(-1, uid, -1)` that changes only this thread (Go's `syscall.Setresuid` would change every thread). The group is then killed and the euid switched back. On 386 and arm the call is `setresuid32`.
- **Why this is safe.**
  - The real and saved uid stay the daemon's, so the child can neither signal nor ptrace that thread.
  - The capabilities stay: the kernel clears them only when the effective uid leaves 0. The test reads every daemon thread's status after a kill: Uid `65532` four times, CapEff `0x4c0`.
  - The id filter allows it: -1, the listed uid (it was allowed for the spawn), and back to the daemon's own uid. This is verified under the real sahinit filter, below.
  - If the way back fails, the goroutine exits still locked, which ends the thread, so no other goroutine ever runs on it. Kills are serialised.
- **Who uses it.** A child that runs as the daemon (the lab), or a root daemon, keeps the plain kill. Close, the idle timer, cancellation, removal and the error paths all go through `killGroup`. A failure is now `kill_failed`.
- **The dumpable flag (found while testing the reviewer's inference, and wider than it).** A euid change clears the process's dumpable flag. So does every spawn: Go forks with `CLONE_VM|CLONE_VFORK`, and the child's setgroups, setgid and setuid run on the daemon's shared memory until it execs.
  - Measured: after the first connection, `PR_GET_DUMPABLE` was already 0, before any kill.
  - With the flag cleared, `/proc/<daemon>` is root's, and `sinetd reload` as the daemon uid fails.
  - `redumpable` puts back the flag the daemon started with, after each spawn and after each kill.
  - It stays safe in the window: a same-uid process still cannot ptrace a child that holds the daemon's caps, because the kernel wants the tracer's permitted set to cover the target's.
- **Also found:** `sinetd reload` as the daemon uid without the daemon's caps is always `pid_mismatch` now. The kernel refuses a reader of `/proc/<pid>/exe` whose permitted set does not cover the daemon's three caps. The README says to reload as root or restart. The test reads `/proc/<pid>/exe` as 65532 holding the same caps.
- **A crash.** A daemon killed outright cannot end its children, and `Pdeathsig` is not delivered across uids. The README says the supervisor's cgroup kill bounds this.

Tests (caps fixture, now with the stand-in id filter):
- `TestPrivilegeIdleChildDies`: ended within idle + 1 s, no service-uid process left, no `kill_failed`, the daemon intact (every thread 65532 with the three caps, `/proc/<pid>/exe` readable as 65532 with the caps).
- `TestPrivilegeRemovedWaitServiceEnds`: a table without the TCP wait service ends its child and closes the held connection.
- `TestPrivilegeUDPWaitRegates`: after idle a datagram from 127.0.0.2, outside `127.0.0.1/32`, gets no answer from a child that would echo anyone.
- `TestPrivilegeSIGTERMLeavesNoChild`: no service-uid process after SIGTERM.
- `TestPrivilegeModel` now also checks the daemon is still dumpable after spawning.

Mutations (each in a fresh container, since a surviving child of one would pollute the next):

| Mutation | Result |
| --- | --- |
| plain kill for every child | killed (idle, removed wait, UDP re-gate) |
| no euid restore | killed (a thread left with Uid `65532 70001 65532 70001`) |
| no `redumpable` after a kill | killed (`/proc/<pid>/exe` unreadable) |
| no `redumpable` after a spawn | killed (`TestPrivilegeModel`) |
| no kill loop in `Close` | **survived, equivalent**: Close cancels every slot's context first, and the cancel kills the child through the same `killGroup`; the loop is a second path |

### P2 (low, regression): 32-bit Linux did not build

`uid > math.MaxUint32-1` overflowed `int`. The helper now reads ids with `strconv.ParseUint(s, 10, 32)` and refuses the all-ones value. `GOOS=linux go vet ./...` passes for amd64, arm64, arm and 386.

### P3 (low, pre-existing): `stderr = "log"` gave a child the daemon's log fd

Fixed (`serve/childlog.go`):
- The child gets a pipe the daemon reads. Each line becomes one `msg=stderr` record with the service and the child's pid. The text is a single quoted value, so a newline or `key=value` in it cannot start a record.
- A line is cut at 512 bytes (`cut=true`). At most 20 lines a second are logged per child, and the rest are reported once with a count.
- `TestChildStderrLog` (portable) sends a forged record, a 4 KiB line, a 200-line flood and a last line with no newline.
- Mutations killed: writing to the daemon's stderr directly, no line cap, no rate.

### P4 (low): the state path was checked resolved but used unresolved

`checkStateDir` now returns the resolved directory, and every state path uses it: the grant socket, the nonce file, the pid file and the metrics socket. A link changed after the check (the nonce file is rewritten on every grant) redirects nothing. The leaf must not be a link.

`TestStateDirResolvedOnce` repoints a link after start, applies a grant and finds the nonce in the original directory. Mutation killed: returning the unresolved path.

Who creates `/run/sinetd`: the host at boot (tmpfiles). Under sahinit it must exist before the start, since the helper opens every `read_write_paths` and `socket_paths` entry. sinetd creates a missing one 0700 only where it can, outside the sandbox.

### P5: `unix` listeners refused outside the lab

A unix listener admits only the daemon's uid, which no child has. At load it is `unix_unreachable` unless the file is a lab or the daemon runs as root (peer root). This covers proxy as well as exec, since `handleConn` applies the uid rule to both. An explicit `peer_uids` list (never root or the daemon) is the later design.

`TestUnixUnreachable`. Mutation killed.

### P6: recorded in the README

- Every connection of a service shares its uid. Without Yama `ptrace_scope` >= 1 a child can `PTRACE_ATTACH` or `pidfd_getfd` a sibling and read or inject another client's session, plaintext after TLS included (reproduced by the reviewer). Hosts must set `kernel.yama.ptrace_scope` >= 1. Per-connection uid pools are a possible later design.
- A child can bind a loopback TCP upstream port while the real upstream is down (pre-existing); prefer Unix upstreams.

### P7: the id filter in the tests

- **The fixture.** It now installs a stand-in for sahinit's id filter on every thread (seccomp with TSYNC), on amd64 and arm64, after `no_new_privs`: setuid-family calls only to 65532, 70001 or -1, the gid calls likewise, and setgroups only to clear. `TestPrivilegeModel` checks `Seccomp: 2` on the daemon.
- **Declined: a committed test against the real launcher.** sahinit's `sandbox.Launch` is internal to its module, so such a test would have to build and run tests inside a sahinit checkout found by path. That was run by hand instead.

Run against a scratch clone of sahinit `fix/landlock-make-sock` at `28a1a51` (the worktree untouched), with the unit gaining `"socket_paths": ["/run/sinetd"]`:
- `sahinit plan --dir` exits 0.
- `sandbox.Launch` starts the real sinetd in **fleet** mode. The claim is `no_new_privs,landlock_v5,caps,id_filter`.
- `grant.sock` and `metrics.sock` are bound 0600.
- A signed grant with two exec rows gets an `ok` receipt with 2 listeners.
- The probe child shows uid 70001, every set 0 but the bounding set, NoNewPrivs 1, Seccomp 2 and fds 0 to 2.
- An idle `/usr/bin/sleep 30` child (stderr `log`) is ended after 1.007 s (exit 137) by the euid switch under the real filter. No uid 70001 process is left, and the daemon still holds `0x4c0` with Seccomp 2.
- The old `feat/unit-caps` loader refuses the new unit (`unknown_field`), so the unit needs the `socket_paths` branch.

## Recheck 2 of batch P

The second review of `6c26abe` reproduced one denial of service across services and found a race in the kill path and a weak test; the owner also asked for a command that creates the state directories. Each item below is one commit, with its tests and the mutations that fail them. Mutations ran on rsync copies (session scratchpad `sinetd-priv-mut3`), each in a fresh privileged `golang:1.26` container started with `--init`; kernel 7.0.12-linuxkit, Go 1.26.11.

### Q1 (medium-high, reproduced): one stopped child stopped every spawn

The forked child did setgroups, setgid and setuid (os/exec `Credential`) before it exec'd the helper. Go forks with `CLONE_VM|CLONE_VFORK`, so between that setuid and the exec the child was the service's uid while the daemon's spawning thread waited in vfork holding `syscall.ForkLock`. A compromised child looping `kill(-1, SIGSTOP)` while connecting to its own service stopped such a child; the spawn never returned and every later spawn, for every service and uid, blocked on the lock (reproduced by the reviewer under setpriv and under sahinit; SIGCONT restored service).

Fix (`serve/cred_linux.go`, `serve/child_linux.go`):
- The helper is forked with no `Credential`. Until its exec the forked child is the daemon's uid, which no service process can signal.
- The helper takes the ids itself (`setIDs`): `setgroups(0)`, `setresgid(g, g, g)`, `setresuid(u, u, u)`, through Go's `syscall` calls, which run on every thread (`AllThreadsSyscall` without cgo, glibc's setxid broadcast with it): if the first thread fails nothing changed, and a thread that disagrees ends the process. The supervisor's filter allows exactly these ids, as it did for os/exec. EPERM is `drop_denied`, any other error `drop_failed`.
- Then, unchanged: on the locked thread, real, effective, saved and filesystem ids and the empty group list are checked (`drop_failed`), keepcaps, ambient, inheritable, permitted and effective are cleared (a change between two non-zero uids keeps them, so the drop still matters), `no_new_privs` set, all of it checked again (`child_caps`), fds from 3 marked close-on-exec, and the service exec'd from that thread. The exec ends every other thread, so the service gets exactly the checked thread's state.
- The uid change clears the parent-death signal os/exec set; the helper sets it again and ends if its parent already died. This keeps a root daemon's children dying with it, as before.
- Before its id change the helper reads only its argv (written by the daemon) and the fixed `SIN_*` environment, which it passes on without parsing; nothing attacker-controlled. `/proc/self/exe` is unchanged.
- After its id change a process of the service's uid can stop or kill the helper. That holds only the one connection: `childStatus` gives up after 5 s (`child_timeout`, new) and the daemon kills it through the euid switch (SIGKILL ends a stopped process). It cannot trace or open the helper: the id change makes it non-dumpable until its exec (measured: `/proc/<helper>/fd` is root's).
- The daemon's EPERM-at-Start mapping is gone (Start no longer changes ids); `drop_denied` comes from the helper and `childStatus` passes it on.
- **Dumpable after a spawn.** With the ids changing in the helper's own memory, a spawn no longer clears the daemon's dumpable flag. Verified: with the `redumpable` call after each spawn removed, `TestPrivilegeModel` (two spawns, no kill, then `/proc/<pid>/exe` read as 65532 with the caps) passes; with `Credential` put back it fails on exactly that read. The call is removed; the kill path still restores the flag (Q2).
- Measured on the way: `/proc/<pid>` itself always shows the task's euid; the dumpable flag shows on the files beneath it (`fd`, `mem`, `oom_score_adj`), which become root's.

Tests (Linux, root, caps fixture; the fixture now lists 70001 and 70002 in the stand-in filter and 70001 to 70003 in `setuid_to`/`setgid_to`):
- `TestPrivilegeStopAllStallsNothing` (the reviewer's vfork probe): a 70001 process loops `kill(-1, SIGSTOP)` for 8 s while the test connects to its own service every 5 ms; a second service of uid 70002 answers in the middle of the attack and after it, and within the status deadline plus 3 s no 70001 process is left. It typically catches 40 helpers stopped after their id change (the service's whole `instances`).
- `TestPrivilegeStalledHelperReclaimed`: a helper that runs the real `setIDs` and then stops itself (a test hook keyed on the service name): every one of its threads (at least two) shows Uid and Gid 70001 four times and no groups, its `/proc/<pid>/fd` is root's, another service still spawns, and the connection is ended after 5 s with `child_timeout`, the helper gone, no `kill_failed`, the daemon intact.
- `TestPrivilegeUnlistedIDDropDenied`: an id in `setuid_to` but not in the filter is `drop_denied`, nothing runs as it.
- `TestRootDaemonDeathEndsChild`: a root daemon killed with SIGKILL takes its 70001 child with it.
- `TestPrivilegeModel`, `TestPrivilegeDropDenied`, `TestChildOfRootDaemon` unchanged and passing; `TestChildHelperRefuses` now runs the helper with no credential (as root it takes 65534 itself and clears leftover groups; as a user, "none" mode is `drop_denied`).
- Run with `CGO_ENABLED=1` (the glibc path) and `CGO_ENABLED=0` (`AllThreadsSyscall`): both pass.

| Mutation | Result |
| --- | --- |
| `Credential` back in the forked child | killed (`TestPrivilegeStopAllStallsNothing`: b answers neither during nor after; `TestPrivilegeModel`: not dumpable after spawns) |
| no `setIDs` | killed (`TestPrivilegeModel`, `TestChildOfRootDaemon`, `TestChildHelperRefuses`) |
| `setresuid` on the calling thread only (raw syscall) | killed (`TestPrivilegeStalledHelperReclaimed`: five threads still 65532); `TestPrivilegeModel` passes, as the exec keeps only the checked thread |
| uid before gid | killed (`TestChildOfRootDaemon`, `TestChildHelperRefuses`: root loses `CAP_SETGID` at the uid change) |
| no `setgroups(0)` | killed (`TestChildHelperRefuses`, `TestChildOfRootDaemon`) |
| EPERM not `drop_denied` / `childStatus` drops `drop_denied` | killed (`TestPrivilegeDropDenied`, `TestPrivilegeUnlistedIDDropDenied`) |
| no `child_timeout` | killed (`TestPrivilegeStalledHelperReclaimed`) |
| no kill after a failed status | killed (`TestPrivilegeStalledHelperReclaimed`: the connection is never ended) |
| no parent-death signal after the uid change | killed (`TestRootDaemonDeathEndsChild`) |

Not done: the capability drop stays on the exec thread only (`capset` is per thread, and with cgo there is no all-threads form); the other threads keep the daemon's caps for the few microseconds until the exec ends them, under the service's uid, non-dumpable.

### Q2 (low): the dumpable flag could be set while a kill thread was switched

`killMu` serialised kills but not spawns, so a spawn's `redumpable` could set the flag while a kill thread ran at a service's euid. The switched task's `/proc` files then belonged to that uid, which could write its `oom_score_adj` and list its fds (reproduced by the reviewer with a stand-in, `tools/window`).

Fix (`serve/kill_linux.go`):
- After Q1 no spawn touches the flag, so the kill path is the only place that sets it: `redumpable` runs only in `killAs`, after the euid is back, under `killMu`, which every switch holds.
- **Decision: a failed switch back ends the daemon.** The old comment said a locked goroutine that exits "ends the thread"; on the main thread the Go runtime wedges instead, and either way the daemon would run on with a thread at a service's euid, and could never again set the flag safely. Now the thread writes `level=ERROR msg=fatal code=kill_failed reason=euid_not_restored` to stderr and calls `os.Exit(1)`, which takes every thread; sahinit's `restart: on-failure` restarts the unit. The kill itself was already sent.

Tests:
- `TestDumpableOnlyAfterRestore` (portable, structural, reads every non-test file whatever its build tags): `PR_SET_DUMPABLE` appears only in `redumpable`, `redumpable` is called exactly once, in `killAs`, after `killMu.Lock` and after the restore.
- `TestPrivilegeNeverDumpableWhileSwitched` (behavioural): every connection to a service whose program the service uid cannot execute spawns a helper (`exec_not_found`) that is killed through the switch, 850 to 2000 kills in 4 s from 8 clients (fewer under `-race`); four samplers read every daemon thread's euid and the owner of its `fd` directory, and a switched thread must never show a service-owned one. It requires at least 100 kills and one switched sample (14 to 57 seen).
- `TestPrivilegeEUIDNotRestoredExits`: the stand-in filter leaves the daemon's own uid out of the uid calls, so the way back fails; the daemon exits 1 within the idle time plus a second, with that log line, and the child it killed is gone.

| Mutation | Result |
| --- | --- |
| the old unlocked `redumpable` after each spawn | killed (`TestDumpableOnlyAfterRestore`; `TestPrivilegeNeverDumpableWhileSwitched` caught it in 3 of 4 runs: "Uid 65532 70001 65532 70001: fd owned by 70001") |
| an extra `redumpable` before the switch back | killed (`TestDumpableOnlyAfterRestore`; the sampler alone missed this window of about a microsecond) |
| `PR_SET_DUMPABLE` set anywhere else | killed (`TestDumpableOnlyAfterRestore`) |
| no `redumpable` after a kill | killed (`TestPrivilegeIdleChildDies`: `/proc/<pid>/exe` unreadable) |
| keep the thread locked and return `kill_failed` (the old behaviour) | killed (`TestPrivilegeEUIDNotRestoredExits`: the daemon runs on) |

### Q3 (test): "service-uid processes left" counted zombies

`serviceProcs` counted every `/proc` entry of the uid, zombies included. A child the daemon killed and a dying daemon never reaped is reparented to PID 1; in a container whose PID 1 does not reap (`docker exec` into `sleep infinity`, no `--init`) it stays a zombie and failed every later test's check. It now skips state `Z`, so the suite no longer depends on a reaping init.

Checked in a privileged container with `sleep infinity` as PID 1 and no `--init`: with the old function, after one earlier run left a zombie, `TestPrivilegeIdleChildDies`, `TestPrivilegeRemovedWaitServiceEnds`, `TestPrivilegeUDPWaitRegates` and `TestPrivilegeSIGTERMLeavesNoChild` fail with that zombie's pid; with the new one the whole package passes with zombies present. Reaping instead was declined: a test process that reaps unknown children (a subreaper calling `wait4(-1)`) would steal the exits of its own `exec.Cmd`s.

### Q4: the kill loop in `Close` is kept

Removing the loop still survives the tests: `Close` cancels every slot first and the cancel kills each child through the same `killGroup`, asynchronously, from os/exec's context watcher. Nothing makes that kill finish before the process exits, so the synchronous loop stays, as the reviewer asked. Making `Close` wait for it deterministically would mean waiting for every `runChild` to reap its child (up to `WaitDelay` each), a change to shutdown timing for the owner to decide; not done.

### Q5 (feature): `sinetd setup-dirs`

`/run` is a tmpfs and the sandboxed daemon cannot create its state directory there, so the owner asked for a command that does, run as root at boot.

- `sinetd setup-dirs [--config path] [--print]` (`cmd/sinetd`, `serve/setupdirs.go`). The owner is `[daemon] run_as` (`run_as_required` without it, `root_refused` for uid or gid 0). The directories are exactly those the daemon checks at start (`stateDirs`): of `grant_socket` and `nonce_file` (fleet), `pid_file`, a Unix metrics socket, and `upstream_root` when used (a local proxy with a Unix upstream, or `upstream_root` named in a fleet file; `config.File.UpstreamRootSet` is new for this). Mode `0700`, or `0711` at or above `upstream_root`; missing parents `root:root 0755`.
- **Never by path.** From `/`, each component is opened with `openat(O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)` relative to the one before; a missing one is made by `mkdirat` in that directory (0700, then `fchown` and `fchmod` on the opened fd); `EEXIST` from a race is opened and checked like any existing one.
- **The same rules as the daemon.** `checkStateDir`'s two checks are now `parentRule` and `leafRule`, which both use, with the run_as uid as the daemon. An existing directory that breaks one, a symlink and a non-directory are refused with the reason (`state_dir`, exit 1) and left unchanged. It is stricter in one way: a symlink anywhere on the path is refused, where the daemon resolves links above the state directory. A passing directory is never changed, so a second run is a no-op.
- `--print` changes nothing and prints `create`, `ok` or `refuse` per directory and the `systemd-tmpfiles` lines. Applying as a user other than root prints the same and is `root_required` (exit 1). Usage errors are 2.
- **Unit: `units/sinetd-dirs.json`**, a `oneshot`/`exit` boot unit running `/usr/local/sbin/sinetd setup-dirs --config /etc/sinetd/sinetd.toml` as uid and gid 0, `restart` `no`, `timeout` 10 s, `pids_max` 16. `units/sinetd.json` gains `"needs": ["sinetd-dirs"]`, so the daemon starts only after it exited 0.
  - **Decision for the owner: no sandbox.** The brief asked for the tightest sandbox (read `/etc/sinetd` and `/usr`, write `/run`). sahinit refuses any sandbox on a root unit (`sandbox_root`, checked: `sahinit plan --dir` on the unit with that sandbox exits 2 `sandbox_root`), and its capability allowlist (`net_bind_service`, `setuid`, `setgid`) has no `chown`, so the job cannot run as another uid either. What bounds it is the program: it acts only on the config's paths, by fd, without following links. Options if that is not enough: a sahinit feature for root units (Landlock without the uid rule), or tmpfiles.
  - `essential` is left at its default (the value of `boot`), as for `sinetd.json`: under `--boot-strict` a failure sends the host to recovery.
- **Checked with sahinit's loader.** In a scratch clone of `sash-init-sock` at `8fdc66a` (the worktree untouched): `sahinit plan --dir` on a directory holding both units exits 0 (`cgroup_trusted sinetd.json`, `cgroup_trusted sinetd-dirs.json`, order `sinetd-dirs`, `sinetd`).
- **Under the real launcher** (that clone, a scratch test like batch P's, privileged `--init` container): sahinit's `unit.Parse` reads `sinetd-dirs.json` and its exec runs as root, creating `/run/sinetd 65532:65532 0700` (a second run prints no `create`); then `sandbox.Launch` starts the static (`CGO_ENABLED=0`) sinetd from `sinetd.json` in fleet mode: claim `no_new_privs,landlock_v5,caps,id_filter`; `grant.sock` and `metrics.sock` bound 0600; a signed grant with four exec rows gets an `ok` receipt with 4 listeners; the probe child is 70001 with every set 0 but the bounding set, NoNewPrivs 1, Seccomp 2, fds 0 to 2, EPERM on signalling the daemon and `setresuid(0)`; an idle `sleep` child ends after 1.005 s; a 70001 process looping `kill(-1, SIGSTOP)` for 6 s while connecting to its own service stops 40 helpers, the 70002 service answers during and after, all 80 stopped helpers end with `child_timeout`, no 70001 process is left, no `kill_failed`, and the daemon still holds `0x4c0` with Seccomp 2.

Tests (`serve/setupdirs_test.go`, `serve/setupdirs_linux_test.go`, `cmd/sinetd/main_test.go`):
- `TestSetupDirsLayout` (root): a fleet file with grant socket, nonces, pid file and a named `upstream_root` in `run/sinetd` and a metrics socket in `run/sinetd/m`, `run` missing: `run` `0:0 0755`, `run/sinetd` `65532:65532 0711`, `m` `0700`, `upstreams` `0711`; then **`checkStateDir` on each, in a process running as 65532, passes**; a second run prints no `create` and changes nothing.
- `TestSetupDirsRefuses` (root): a symlinked state directory, a symlinked parent, a file, owner 12345, mode 0770, a 0777 parent, a parent owned by 12345: each `state_dir` with its reason, the path unchanged, nothing made beneath.
- `TestSetupDirsPrint` (root or not): nothing is made; the `create` and tmpfiles lines are printed. `TestSetupDirsNotRoot` (as a user): `root_required`, the plan printed, nothing made. `TestSetupDirsRunAs`: `run_as_required`, `root_refused` for `0:x` and `x:0`. `TestStateDirsList`: local, local with a Unix upstream, fleet, fleet with `upstream_root`.
- `TestSetupDirsCommand`: exit 2 for an extra argument or unknown flag, 1 with the reason without `run_as`, `--print` output, and as a user exit 1 with nothing made.

| Mutation | Result |
| --- | --- |
| `leafRule` without the owner check / without the mode check | killed (`TestSetupDirsRefuses` owner / group-writable) |
| `parentRule` without the writable check / without the owner check | killed (`TestSetupDirsRefuses` writable parent / parent owner) |
| follow links (no `O_NOFOLLOW`) | killed (symlink: wrong reason; symlinked parent: made a directory through the link) |
| no check of an existing directory | killed (four refusal cases) |
| `--print` applies | killed (`TestSetupDirsPrint`) |
| run_as uid or gid 0 allowed | killed (`TestSetupDirsRunAs`) |
| no root check (as uid 1000) | killed (`TestSetupDirsNotRoot`, `TestSetupDirsCommand`) |
| always 0700 / no `fchmod` / no `fchown` | killed (`TestSetupDirsLayout`; without `fchmod` the 65532 `checkStateDir` is EACCES under the 0700 parent) |
| no grant and nonce directories in fleet | killed (`TestStateDirsList`) |

Accepted as untestable: `fchown`/`fchmod` by path instead of by fd differs only if the directory is swapped between the calls, a race no test reaches on demand; every parent on the way is root's or the daemon's and not writable by anyone else, so only root or the daemon could swap it.

### Recheck 3 of batch P: follow-ups

The re-check of `ec41360` held Q1 to Q5 and asked for four small changes.

- **Parent-death signal, as it is.** The kernel checks the signal against the dying daemon's credentials, so a 65532 daemon's children of another uid never get it (as the README says); the helper's re-arm matters only for a root daemon's children (and a lab child keeps os/exec's). The comments in `child_linux.go` and `cred_linux.go` now say so; the prctl stays for the root case (`TestRootDaemonDeathEndsChild`).
- **`upstream_root`.** setup-dirs makes it the daemon's, 0711, so an upstream server of another uid cannot bind there; the README says root makes a per-upstream subdirectory owned by that server's uid, reached through the 0711 traversal. An existing state directory at or above `upstream_root` that passes the daemon's rules but is narrower than 0711 is now refused with the reason (refuse, never fix) instead of reported `ok`: `TestSetupDirsRefusesNarrowMode`.
- **A narrower load for root.** `config.LoadDirs` reads the file as `Load` does and applies the same checks to version, source, `run_as`, the state paths, `upstream_root`, metrics, the id lists and the service count, with unknown fields refused, but stops after the daemon table: no control key, certificate, key, command stat or user lookup. Of the services it reads only whether a proxy names a Unix upstream (still under `upstream_root`, `bad_upstream`). `setup-dirs` uses it. `TestLoadDirs`: a local file with an unreadable key, a missing certificate and a missing command, and a fleet file without its control key, fail `Load` and pass `LoadDirs`; an unknown field, a bad `run_as`, a bad source, relative paths and an upstream outside the root fail both. `TestSetupDirsCommand`: `setup-dirs --print` on a file whose TLS key and certificate are missing exits 0, where `check` exits 1. Mutations, each killed: `LoadDirs` running the full parse (`TestLoadDirs`: `exec_not_found`), `setup-dirs` back on `Load` (`TestSetupDirsCommand`: `bad_cert`), no upstream check in `LoadDirs` (`TestLoadDirs`). Also killed: the helper without the re-arm (`TestRootDaemonDeathEndsChild`), and no narrow-mode refusal (`TestSetupDirsRefusesNarrowMode`).
- **Later design: no root unit.** A supervisor feature that creates a unit's runtime directory (owner, mode, under `/run`, before the start, as systemd's `RuntimeDirectory=`) would remove `sinetd-dirs.json` and the root step entirely.
- **`TestDumpableOnlyAfterRestore` is a tripwire, not a proof.** It matches the names `PR_SET_DUMPABLE` and `redumpable`; a raw `prctl` syscall, a constant under another name or a call through a function value would get past it. It catches the regressions seen so far (the unlocked call after a spawn, a call before the switch back); `TestPrivilegeNeverDumpableWhileSwitched` is the behavioural check, and it samples a race.

## Batch B: signed lease order (M5), as built

Branch `feat/lease-seq` from `fix/privilege-model` at `9f03c4d`, with systemapi.io `feat/sinetd-listen` (control plane and agent). The reviewer's `probe/m5.js` reproduced it: deliver B (a later revocation), then A (issued earlier, fresh nonce, later expiry): A applied and rolled the table back; a stale same-table renewal shortened the deadline.

Design, as built (each claim checked against the code):
- **The seq is inside the signed payload, not the envelope.** The agent's verifier accepts only envelope `v:1`, and `payload_sha256` = SHA-256(`listen\n` + payload) already signs the payload, so a seq there is signed with no envelope change; the receipt's `table_sha256` = SHA-256(payload) then covers it, binding a receipt to the exact grant with no receipt or agent change. Verified: `lease.Verify` hashes the whole payload; the agent's `deliverListen` compares the receipt hash to SHA-256 of the payload it forwarded.
- **Canonical table v2:** `sinetd-listen-v2`, `seq=<1..9007199254740991, no leading zeros>`, then `n=` and the rows exactly as v1 (`lease.SplitSeq` returns the v1-equivalent table; `lease.Parse` is unchanged). The control plane rewrites the API's v1 header to `sinetd-listen-v2\nseq=<seq>\n`.
- **seq** is the control plane's issue time in microseconds, strictly increasing per host (`cp_listen_seq`, `GREATEST(last+1, now)`, in the `listen_grant` audit transaction, the lease signed with the same `now`).
- **Checks, in `applyGrantLocked` after `Verify` and the expiry check, before the nonce is spent:** `bad_seq` (malformed, or outside (expires-330)*10^6 <= seq <= expires*10^6, tying a seq to its own lease), `seq_required` (v1 with `require_seq`), the cold rule, then `lease_stale` (seq at or below the mark, or v1 once the v2 latch is set).
- **State file `sinetd-state/2`** replaces `sinetd-nonces/1`: `key=` (the control key fingerprint), `host=`, `seq=` (mark), `v2=` (latch), then the nonce lines; the mark, the latch and the nonce are written together (temp, fsync, rename, directory fsync) before the lease takes effect; a failed write is `lease_state` and leaves the mark. Migration: a `sinetd-nonces/1` file is not migrated (it has no mark): `lease_state_legacy`, cold. A missing, malformed, or other-key/other-host file is cold with mark 0.
- **Cold rule and latches.** While cold nothing is written; the mark and the latch are kept in memory and enforced, and the first warm write carries them (`TestSeqColdThenWarm`). Every lease an earlier instance could have applied expires by start + 300, so the cold rule covers order across lost state as it covers replay.
- **Same table** is decided on the hash of the v1-equivalent rows (`rowsHash`), so a new seq does not rebind; the receipt's `table_sha256` is updated to the new payload. A later seq with a shorter expiry is accepted.
- **Break-glass:** `sinetd reset-state [--config path]`, root only, removes the state file by fd from `/` without following links, with the daemon's directory rules; anything but a regular file is refused with the reason.
- **Rollout:** v1 and v2 accepted, v1 only until the latch is set; `[daemon] require_seq = true` refuses v1 (`seq_required`). An old sinetd reads `sinetd-listen-v2` as `bad_table` after spending the nonce, determinate and changing nothing (its `Parse` refuses any other header). Order: daemons, control plane, then `require_seq`.

Departures and decisions:
- **`require_seq` defaults to false.** True would refuse every v1 grant a not-yet-upgraded control plane signs, breaking the daemons-first order; the latch already makes v1 stale on a daemon once it has applied v2, so the residual is v1 leases from a control plane that never signs v2. It is the documented production setting once the control plane signs v2.
- **The order of the checks** puts `seq_required` and `bad_seq` before the cold rule and `lease_stale` after it. All refuse before the nonce is spent, so the order changes only the code reported.
- **A loaded mark beyond the daemon's clock plus 330 s is malformed (cold, mark 0)**, the same rule the nonce lines already had. Keeping it instead would refuse every lease until the clock caught up. Either way the cold rule assumes the clock did not step back. (Superseded by S1 in "Recheck of batch B": such a file is now kept, cold.)
- **New codes** in the receipt and `Code`: `bad_seq`, `lease_stale`, `seq_required`, `lease_state_legacy`, `lease_state_mismatch` (the last two only in the start log).

Tests: `TestSplitSeq`, `TestSeqWindow`, `TestSeqTable`, `TestStateMetadata` (lease); `TestSeqRollbackRefused` (the m5 probe, and a second lease at the mark), `TestSeqRenewalOrder` (stale shortening refused, later seq with shorter expiry accepted, generation kept, receipt hash, no rebind, v1 after v2), `TestSeqV1ToV2SameTable`, `TestSeqRestart` (replay and an older lease refused after a restart, the state text), `TestSeqOutsideWindow`, `TestRequireSeq`, `TestSeqStateMismatchCold` (other key, other host, legacy), `TestSeqColdThenWarm`, `TestSeqWriteFailureKeepsMark` (serve); `TestRequireSeqOption` (config); `TestResetStateRefusals`, `TestResetStateRoot` (Linux, root), `TestResetStateCommand`; `TestSystemAPIListenVector` (both vectors). End to end, systemapi.io `tests/listen-daemon.test.js` runs the m5 probe, renewals, a restart, the cold start and `require_seq` against the built binary, and `systemapi-agent` `TestListenRealDaemon` runs a Node-issued v2 lease through the real agent dispatcher into this daemon, an older seq refused, a revocation, and a cold daemon refusing the same lease.

| Mutation | Result |
| --- | --- |
| seq: leading zero, above MaxSeq, non-digit accepted | killed (`TestSplitSeq`) |
| window without the low bound / the high bound | killed (`TestSeqWindow`, `TestSeqOutsideWindow`) |
| state: no key/host check, host only, key only | killed (`TestStateMetadata`, `TestSeqStateMismatchCold`) |
| state: legacy read as bad, no latch/mark consistency, no mark ceiling, latch always written 0 | killed (`TestStateMetadata`, `TestSeqRestart`) |
| no `bad_seq` check, no `require_seq` check | killed (`TestSeqOutsideWindow`, `TestRequireSeq`) |
| no stale check for v2, `<` for `<=`, no v1-after-latch check | killed (`TestSeqRollbackRefused`, `TestSeqRenewalOrder`, `TestSeqRestart`) |
| mark or latch not written; mark not kept in memory; mark not loaded; mark moved on a failed write; written while cold | killed (`TestSeqRestart`, `TestSeqColdThenWarm`, `TestSeqStateMismatchCold`, `TestSeqWriteFailureKeepsMark`, the cold tests) |
| same table on the payload hash; receipt hash not renewed; rows parsed from the v2 payload; state bound to a wrong key | killed (`TestSeqV1ToV2SameTable`, `TestSeqRenewalOrder`, the v2 tests, every warm test) |
| `lease_stale` not a known code (receipt says `backend`) | killed (`TestSeqRollbackRefused`) |
| reset-state: no root check (macOS, as a user), no regular-file check, no directory rules, links followed, local file accepted, run_as root accepted | killed (`TestResetStateRefusals`, `TestResetStateRoot`) |

## Recheck of batch B

The recheck of `aa88de7` found one defect and one parser looseness.

### S1 (low-medium, reproduced): a clock step back plus a restart erased the mark and the nonces

`parseState` treated a loaded `seq` above (clock + 330 s) * 10^6, or a nonce expiry above clock + 330 s, as a malformed file, and `loadNonces` then went cold with mark 0 and no nonces. Probe: A (opens a listener, seq t, expiry t+300) applies; B (revocation, seq t+10) applies; the daemon restarts with its clock 400 s behind; the file is discarded; once the clock passes t+1, A applies again (rollback, and A's nonce replayed). Reproduced on `aa88de7`'s code by `TestSeqClockStepBackKeepsMark` (A applied: `<nil>`). The ceiling rule fired essentially only when the cold rule's no-step-back assumption was already broken, which is exactly when the control-plane-clock mark is the protection left.

Fix: such a file is `lease_state_ahead`. `LoadState` checks key and host first (a mismatch still loads nothing), then returns the state and loads every nonce with that code; `loadNonces` goes cold (floor start + 300) as for any load error but keeps the mark, the latch and the nonces. `lease_state_ahead` appears only in the start log.

What the state guarantees after a step back:
- **Order.** The mark is a control-plane issue time, independent of the daemon's clock, so `lease_stale` still refuses every lease at or below it. Rollback across the restart needs a lease with seq above the mark, which the control plane signs only after B.
- **Replay.** Every kept nonce is still `replay`, under any seq.
- **The cold rule still applies on top.** It covers what the file cannot: leases an earlier instance applied while it was itself cold and did not write. That part still assumes no step back; a step back inside such a window is the residual the cold rule always had. Nothing is written until the clock reaches the floor.
- **Liveness.** The control plane's seq is strictly increasing per host (`GREATEST(last+1, now)`), so its next lease is above the mark whatever the daemon's clock says; what holds leases back while the daemon's clock is behind is `Verify`'s expiry bound (`expiry_too_far`), unchanged by this fix. If the control plane can never exceed the mark (its own clock jumped ahead and its counter was reset), every lease is `lease_stale` and `sinetd reset-state` is the override, as before.

Pruning: an entry is dropped only once the clock passes its expiry by Skew (30 s), as before. An expiry ahead of a stepped-back clock is live (its lease becomes acceptable once the clock reaches expiry - 300), so it is kept, and it counts toward `NonceStateMax`. The set stays bounded: the parser refuses a file with more than 4096 entries, and `Consume` refuses a 4097th live one with `lease_state_full`; with a full set of ahead nonces that is a refusal until they expire, fail closed. A full set needs more than 13 leases a second, which the control plane does not sign.

The write path under a stepped-back clock: the first warm write encodes the whole in-memory set (only entries past expiry + 30 s are pruned) and a mark that is the loaded mark or a later seq (a lease applies only above it), so it drops neither a loaded mark nor a loaded nonce; a restart afterwards still refuses both (`TestSeqClockStepBackKeepsMark`, `TestSeqAheadNonceStaysCold`).

A genuinely corrupt file (unparseable, wrong key or host, inconsistent latch, over the cap) is still cold with mark 0. Decided: a parseable `seq` from an otherwise damaged file is not kept as a lower bound. The daemon writes by temp file, fsync and rename, so a damaged file comes from disk damage or another writer, and its seq line is no more trustworthy than the rest: a garbled digit can only raise it, which locks the daemon out until `reset-state`; a file for another key or host belongs to another seq space. The residual is a step back and a corrupted file together, the same residual the cold rule always had.

Tests: `TestStateAhead` (mark ahead, nonce ahead: state returned, nonces replay before and after their lease becomes applicable; another key, a bad line, a malformed ahead nonce: nothing kept), `TestStateAheadCap` (4096 ahead nonces load; the next is `lease_state_full`; room once they expire; 4097 is `lease_state_bad`), `TestSeqClockStepBackKeepsMark` (the probe: mark, latch and floor after the restart, A `lease_stale`, A's nonce under a later seq `replay`, refusals write nothing, the first warm write carries the nonces and the new mark, a second restart refuses both), `TestSeqAheadNonceStaysCold` (an ahead nonce with no mark: cold on top, replay, nothing written while cold, kept by the first warm write and after a restart). The pinned cases changed with the code: "mark beyond lease" and "beyond any lease" in `TestStateMetadata` and `TestNonceStateStrict` are now an ahead mark without its latch and an ahead nonce followed by a bad line, both still `lease_state_bad`.

| Mutation (rsync copy) | Result |
| --- | --- |
| ahead mark refused as malformed (the old rule) | killed (`TestSeqClockStepBackKeepsMark`, `TestStateAhead`, `TestStateAheadCap`) |
| ahead nonce refused as malformed (the old rule) | killed (`TestSeqAheadNonceStaysCold`, `TestSeqClockStepBackKeepsMark`, `TestStateAhead`, `TestStateAheadCap`) |
| ahead: nonces not loaded | killed (same four) |
| ahead loaded warm (`LoadState` returns nil) | killed (same four) |
| serve treats `lease_state_ahead` as warm | killed (`TestSeqAheadNonceStaysCold`, `TestSeqClockStepBackKeepsMark`) |
| serve zeroes the mark on any load error | killed (`TestSeqClockStepBackKeepsMark`) |
| prune drops expiries ahead of the clock | killed (same four) |
| parse cap removed; `Consume` cap removed | killed (`TestStateAheadCap`) |
| first warm write drops ahead nonces | killed (`TestSeqAheadNonceStaysCold`) |
| first warm write writes mark 0 | killed (`TestSeqClockStepBackKeepsMark`) |

### S2 (info): the table parser accepted non-canonical numbers

`parseID` parsed `uid=00` as 0 and `uid=01000` as 1000, though `Parse` is documented to accept exactly what `Canonical` emits. No bypass (uid 0 is still `root_refused`), but two spellings of the same rows hash differently, so a renewal spelled the other way rebinds instead of extending, and the control plane's syntactic `uid=0` pre-check is sidestepped by `uid=00`. The same looseness was in every other number: `strconv.Atoi` took `+` signs and leading zeros for `n`, `port`, `instances`, `argv` and `allow`, and `digits`+`Atoi` took leading zeros in `cps` and `idle`. Whitespace was already refused (`Atoi` and `digits` reject it), `wait`/`tls` are exact `0`/`1`, and the seq line was already strict.

Fix: one `number` helper, used by every numeric field: ASCII digits, no sign, no leading zero except `0` itself, at most 10 digits. Codes are unchanged per field (`bad_id`, `bad_port`, `bad_instances`, `bad_cps`, `bad_idle`, `bad_argv`, `bad_table` for `n` and `allow`). `uid=0` still parses and is refused later as `root_refused`. With this, `Canonical(Parse(text)) == text` for every accepted table. The shared vectors are unchanged and still verify (`listen-vector.json`, `listen-vector-v1.json` byte-identical to systemapi.io `controlplane/testdata`).

Left as is, recorded: allow entries (`net.ParseCIDR`) and argv are verbatim strings, so they round-trip, but `10.0.0.0/08`, `10.0.0.1/8` and `0::1/128` are accepted spellings of networks that also have another spelling. They hash differently (a renewal spelled the other way rebinds); there is no security effect. Requiring the `IPNet.String()` form would refuse tables the control plane signs today as the API user spelled them, so it is a control-plane change first (normalize, then the daemon can require it).

Tests: `TestParseCanonicalNumbers` (24 loose spellings across every numeric field refused with their code; `uid=0`, `allow=0`, `n=0` accepted; `Canonical(Parse(text)) == text`). The reviewer's probe on the fix: `uid=01000` and `uid=00` are `bad_id`, `uid=0` and `uid=1000` parse.

| Mutation (rsync copy) | Result |
| --- | --- |
| `number` accepts leading zeros | killed (`TestParseCanonicalNumbers`) |
| `number` refuses `0` itself | killed (`TestParseCanonicalNumbers`, `TestIDBounds`, `TestSystemAPIListenVector`) |
| old parsing back for uid/gid, port, instances, cps, idle, argv, header counts (each separately) | killed (`TestParseCanonicalNumbers`) |

## Integration points (raised before the review)

1. **Caps under sahinit.** This is the decision above, and it is folded into batch P.
2. **The README overstates reload.** README:88 says "sahinit has no reload operation". sahinit has `ctl reload`, but it runs only a sash unit's `reload` entry, so it cannot reload this exec unit. Fix the line: "sahinit's `ctl reload` applies only to sash units; reload sinetd with `sinetd reload` (SIGHUP)." Batch A.
3. **The control-plane side is not lined up to merge.** The server and agent side (`docs/sah-listen.md`, signed table delivery) was local commit `16beacf` on Ryan's `sash-jobs-contract`. It is now lifted onto systemapi.io `feat/sinetd-listen`, off `origin/main` at `713027a`, in `/Users/ryan/development/systemapi.io-sinetd`.
   - The conflicts were unions: the `listen` action beside `recording_read`, both imports in `router.js`, the listen test in `package.json`, `listenConfigured` and both tests in `capabilities_test.go`, and the listen flags beside `--wauth`/`--secsvc-socket`.
   - It needs its own review, which covers the agent's `--listen-uid` pin and receipt handling (the review could not check these) and batch B.
   - When it merges, `docs/sah-suite.md`'s "Wired join" gains the listen delivery in the same change.

## Threats

What this contract adds to sinetd's threat notes:
- a compromised exec child: H1, L6, L8;
- a concurrent client's plaintext: H2;
- local fd exhaustion as a permanent outage: M3;
- an allow list that does not apply: M4, L9;
- lease replay and rollback: M5 (batch B: a signed seq, a persisted high-water mark and v2 latch);
- a planted pid file: L7;
- a signed table that asks for root: I10.

Not covered: a compromised control plane signing a hostile table. The table rules (I10, M4) bound what such a table can ask for.
