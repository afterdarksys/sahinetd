# Listen lease

sinetd accepts one grant at a time on its Unix socket. The socket path defaults to `/run/sinetd/grant.sock`, mode 0600. The peer uid must be the daemon uid. A peer that cannot be identified is refused. The daemon writes no response.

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
- `nonce_hex` is 32 lowercase hex characters. The daemon remembers a nonce for about 10 minutes, in memory only, and only after the lease verifies. A replay is refused.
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

The `listen` action is not wired in systemapi. sinetd will refuse a grant until a control plane that signs `listen` is enrolled and pointed at this socket.
