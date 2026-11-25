# Listen lease

sinetd accepts one grant at a time on its Unix socket. The socket path defaults to `/run/sinetd/grant.sock`, mode 0600. The peer uid must be the daemon uid or root. A peer that cannot be identified is refused. The daemon returns a framed apply receipt (below).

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
- `nonce_hex` is 32 lowercase hex characters. The daemon remembers a nonce for about 10 minutes in memory, and until its lease's expiry in `nonce_file`, only after the lease verifies, and writes it there before the lease takes effect. A replay is refused, after a restart too. A daemon that starts without a readable, well-formed `nonce_file` refuses any lease expiring within 300 seconds of its start (`lease_state_cold`) and accepts a later-expiring one; a nonce it cannot write refuses the lease (`lease_state`).
- `payload_sha256` is the hex SHA-256 of the ASCII bytes `listen\n` followed by the canonical table.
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

The payload is a canonical table. The header is `sinetd-listen-v1` and `n=<count>`. Rows are strictly sorted by name. The same table hash extends `expires_unix` and does not rebind. A different hash replaces the listeners. When the clock is strictly after `expires_unix`, fleet listeners close and the process stays up. The next valid lease opens them again.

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

`internal/lease/testdata/listen-vector.json` is a Node-issued public test
vector, shared with the SystemAPI agent. It is not a deployment credential.
