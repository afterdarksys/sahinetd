# Listen lease

sinetd accepts one grant at a time on its Unix socket. The socket path defaults to `/run/sinetd/grant.sock`, mode 0600. The peer uid must be the daemon uid or root. The daemon does not defend against a process with its own uid, so its uid must be a dedicated one, and the delivering agent runs as root. A peer that cannot be identified is refused. The daemon returns a framed apply receipt (below).

The frame is a 4-byte big-endian length, then a JSON object. The length must be from 1 through 65536. The JSON is:

```json
{"lease": { }, "payload": "<canonical table>"}
```

Unknown JSON fields are rejected.

## Lease

The lease is a `systemapi-lease-v1` envelope and nothing else. `v` is 1. `intent_sha256` is empty. A v2 lease, or any lease that carries `intent_sha256`, is malformed. The action is `listen`. A `tcp:open` signature is not a listen grant, and a listen signature is not a `tcp:open` grant.

Fields:

- `host_id` must match the daemon's enrolled host. The compare is constant time. A different length does not match.
- `expires_unix` may be up to 30 seconds in the past and at most 300 seconds ahead of the daemon clock.
- `nonce_hex` is 32 lowercase hex characters. The daemon remembers a nonce for about 10 minutes in memory, and until its lease's expiry in the state file (`nonce_file`, below), only after the lease verifies and passes the order checks, and writes it there before the lease takes effect. A replay is refused, after a restart too.
- `payload_sha256` is the hex SHA-256 of the ASCII bytes `listen\n` followed by the canonical table (v1 or v2, below), so it signs the seq.
- `signature` is the base64 of an Ed25519 signature over the canonical lease text:

```text
systemapi-lease-v1
<host_id>
listen
<expires_unix>
<nonce_hex>
<payload_sha256>
```

The control public key is the base64 of the raw 32-byte Ed25519 key, read from the pinned file at start. The daemon logs the SHA-256 fingerprint of that key. A different key on reload is `control_pubkey_changed` and the process exits. The daemon does not read an agent state file.

## Table

The payload is a canonical table, v1 or v2. A v1 table's header is `sinetd-listen-v1` and `n=<count>`. Rows are strictly sorted by name. Every number (`n`, `port`, `uid`, `gid`, `instances`, both parts of `cps`, `idle`, `argv`, `allow`) is ASCII digits with no sign, space or leading zero (`0` itself where zero is allowed), and `wait` and `tls` are `0` or `1`: the table parses only in the spelling the canonical encoder emits, so `uid=00` and `uid=01000` are `bad_id`. Allow entries and argv are carried verbatim. A v2 table carries a signed sequence on line 2 and is otherwise exactly v1:

```text
sinetd-listen-v2
seq=<decimal 1..9007199254740991, no leading zeros or sign>
n=<count>
<the rows exactly as v1>
```

For example `sinetd-listen-v2\nseq=1800000000000000\nn=0\n` is the empty table with seq 1800000000000000. The daemon reads it as the v1 table `sinetd-listen-v1\nn=0\n` with that seq. The same rows (the v1-equivalent table's hash, whatever the seq or header) extend `expires_unix`, keep the generation and do not rebind; a later seq with a shorter expiry is accepted (the control plane's choice). Different rows replace the listeners.

## Order (batch B)

The control plane issues `seq` as the issue time in microseconds, made strictly increasing per host. After the signature verifies and before the nonce is spent, the daemon checks, in order:

1. A malformed `seq` line is `bad_seq`; a header that is neither v1 nor v2 is `bad_table`.
2. `bad_seq` unless (expires_unix - 300 - 30) * 10^6 <= seq <= expires_unix * 10^6. This ties a seq to its own lease, so one lease cannot push the mark past every later lease.
3. With `[daemon] require_seq = true`, a v1 table is `seq_required`.
4. The cold rule (below): `lease_state_cold`.
5. `lease_stale` if seq is at or below the high-water mark, or the table is v1 and a v2 lease has applied (the v2 latch).

Then the nonce is consumed and the state file is written with the new mark, the latch and the nonce, in one file, before the lease takes effect; a failed write is `lease_state` and leaves the mark where it was. An earlier-issued lease delivered after a later one is therefore `lease_stale` (a revocation cannot be rolled back), and a stale renewal cannot move the deadline.

Rollout: a v1 table is accepted until any v2 lease has applied (unless `require_seq`). A daemon from before batch B reads `sinetd-listen-v2` as `bad_table` after spending the nonce, a determinate refusal that changes no listener. Deploy daemons first, then the control plane, then set `require_seq = true`, the production setting. It defaults to false so that order works.

## State file

`nonce_file` (default `/run/sinetd/nonces`) holds `sinetd-state/2`, strictly parsed:

```text
sinetd-state/2
key=<hex SHA-256 of the raw control public key>
host=<host_id>
seq=<high-water mark, 0 when none>
v2=<1 once a v2 lease has applied, else 0>
<nonce_hex> <expires_unix>
...
```

`seq` and `v2` agree (`seq=0` exactly when `v2=0`). More than 4096 nonces, a duplicate, an empty line or any other deviation is malformed. A well-formed file whose mark or an expiry is later than the daemon's clock plus 330 s was written before the clock stepped back (`lease_state_ahead`, below). The file is written as a fresh 0600 temp file, fsynced, renamed into place, and the directory fsynced.

At start, a missing, unreadable or malformed file, the older nonce-only `sinetd-nonces/1` format (not migrated: it has no mark), or a file for another control key or host makes the daemon cold, with mark 0 and no latch: it refuses any lease expiring within 300 seconds of its start (`lease_state_cold`) and accepts a later-expiring one. Every lease an earlier instance could have applied expires by then, so the cold rule covers both replay and order across the lost state. While cold nothing is written; the mark and the latch are kept in memory and enforced, and the first write once now reaches the floor carries them. After that every lease is written (the warm latch), even if the clock steps back.

The cold rule assumes the daemon's clock did not step back. When it did, by more than 30 s, and the file shows it (`lease_state_ahead`: the mark or an expiry is beyond the clock plus 330 s), the daemon is cold as above but keeps the file's mark, latch and nonces instead of starting from mark 0. The mark is the control plane's clock, so a lease at or below it is still `lease_stale` and a kept nonce is still `replay`; the cold rule applies on top. A kept nonce is pruned only once the clock passes its expiry by 30 s, and counts toward the 4096 meanwhile. Until the control plane signs past the mark every lease is `lease_stale`; if it never will, `sinetd reset-state` is the override. A malformed file, or one for another key or host, still keeps nothing.

`sinetd reset-state` (root only) removes the state file, for a mark that has run ahead of the control plane; stop the daemon first. The next start is cold. When the clock is strictly after `expires_unix`, fleet listeners close and the process stays up. The next valid lease opens them again.

`source=local` does not accept grants. With no lease yet, fleet mode is degraded, reason `no_lease`. After a lapse the reason is `lapsed`.

Audit rows (`listen_grant`, `listen_renew`, `listen_apply`, `listen_reject`, `listen_lapse`) belong on the systemapi chain. This binary records accepts in its journal and on the loopback metrics listener.

The companion SystemAPI implementation signs `listen` grants only through its explicitly enabled administrative route. Configure matching host/key enrollment and the local delivery socket before enabling it.

## Apply receipts (v1)

An authenticated sender now reads one response with the same four-byte
big-endian JSON length framing. The request format is unchanged. The daemon
accepts its own uid or uid 0 (the privileged SystemAPI agent); all other peers
are rejected before their frame is read. Socket mode remains 0600.

```json
{"v":1,"ok":true,"instance_id":"0123456789abcdef0123456789abcdef","generation":1,"table_sha256":"<64 lowercase hex digits>","expires_unix":1800000060,"listeners":1}
```

`table_sha256` is the SHA-256 of the exact payload of the lease last applied or renewed (v2 included), so a receipt names the exact grant.

A refusal has `ok:false` and a stable `error` token, with the daemon's observed
state in the remaining fields. No active fleet table means an empty hash and
expiry zero. Generations are scoped to the random daemon `instance_id`, start
at zero, and advance on an applied table or lease lapse. A same-table renewal
updates expiry without advancing the generation. A receipt describes the apply
instant; it is not a continuing health assertion or a signed authorization.

Requests with an already elapsed expiry cannot open or renew listeners, even
inside the verifier's clock-skew allowance. A consumed nonce cannot be retried;
issue a fresh lease after any failed or uncertain delivery. An empty canonical
table (`sinetd-listen-v1\nn=0\n`) explicitly closes every fleet listener.

At most 16 grant connections are handled concurrently. Reading a frame has a
five-second deadline; a competing apply returns `busy`. New listener binds
share a 20-second context, shortened to the remaining authorization lifetime.
Writing the receipt has a five-second deadline. Filesystem reads remain subject
to the underlying filesystem. A missing response is an **unknown outcome**:
the sender must not claim either successful application or rollback.

New-address bind failures and validation failures leave the active generation
in place. Changes to backend, TLS mode/certificate paths, or wait mode on an
existing address currently return `restart_required` before changing anything.
Policy/command updates and certificate-content reloads at unchanged paths still
work in place. This conservative restriction replaces the old destructive
replacement path, which could lose a listener and still return success.

## SystemAPI delivery

The companion SystemAPI implementation adds an opt-in
`POST /api/v1/hosts/:id/listen` route and the `listen_apply` / `listen_result`
agent frames. See SystemAPI `docs/sah-listen.md` for authentication, enablement,
renewal, deployment and test instructions. The agent verifies the lease itself,
then sinetd independently verifies it. Both must pin the same control key and
host ID. The agent pins the local daemon's Unix peer uid with `--listen-uid`.

`internal/lease/testdata/listen-vector.json` (a non-empty v2 table with the
pinned seq 1800000000000000) and `listen-vector-v1.json` are Node-issued
public test vectors, byte-identical to SystemAPI's `controlplane/testdata`.
They are not deployment credentials.
