# sinetd review 1: contract

2026-11-25. Branch `fix/review-1`, from `main` at `a8b29fe`.

This contract fixes what the first adversarial review of `a8b29fe` found, and three integration points raised before that review. The review was read-only and rated the code MEDIUM-HIGH: 2 high, 3 medium, 4 low and 1 info finding.

Each finding is marked (reproduced) when a probe test showed it, or (inferred) when it was read from the code. The reviewer's probe tests are in the session scratchpad (`sinetd-review/internal/serve/probe_test.go`, `race_test.go`). Here they become regression tests that assert, instead of logging.

The usual loop applies: build as local commits, adversarial review, fix, verify (vet, tests, `-race`, no AI attribution), then ask Ryan before any push.

## Status

| Batch | Contents | State |
| --- | --- | --- |
| A | H2, M3, M4, L6 to L9, I10, the untested checks | built on this branch |
| P | H1, the privilege model, with points 1 and 2 below | **waiting on Ryan's decision** |
| B | M5 (signed order and restart replay), with point 3 | cross-repo: sinetd plus systemapi.io `feat/sinetd-listen` |
| A, recheck | R1 to R4, the nonce hardening (H), the smaller notes | built on this branch |

## Decision for Ryan (blocks batch P)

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
- **Paths a child cannot write.** The grant socket, the metrics socket and the pid file live where an exec child cannot write: a root-owned directory, or one owned by the daemon with no write for the child's uid. `/run/sinetd` stays `0750 root:sinetd` with files the daemon creates, and children never run as the daemon.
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

Fix, after the decision:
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

Not covered: a writer with the daemon's uid (an exec child, until batch P) can truncate the file and replay; deleting it only makes the daemon cold.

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
- lease replay and rollback: M5;
- a planted pid file: L7;
- a signed table that asks for root: I10.

Not covered: a compromised control plane signing a hostile table. The table rules (I10, M4) bound what such a table can ask for.
