# Vault Syncryption HTTP Protocol (v1)

The FastAPI app in `backend/` implements this document, at protocol version `1`
(section 13). The plugin's TypeScript types are generated from the app's OpenAPI schema.
Crypto details live in [crypto.md](crypto.md).

[api.md](api.md) is the endpoint reference, generated from that schema: every path, its
parameters, its request and response bodies and every field of every model. This document
explains the flows that reference only lists.

## 1. Conventions
- **Base URL:** the configured endpoint, e.g. `https://notes.example.com`. The plugin
  accepts `http://` only for `localhost`, `127.0.0.0/8` and `[::1]`. All paths
  below are under `/api/v1`, except `/`, `/health`, `/metrics`, `/admin` and the icons
  (`/favicon.ico`, `/icon-32.png`, `/icon-128.png`, `/icon-256.png`).
- **Bodies:** JSON (`application/json`), except blob uploads and downloads, which are
  `application/octet-stream`.
- **Binary values in JSON:** `b64u` (base64url, no padding).
- **IDs:**
  - `userId`, `vaultId`: UUIDv4 strings.
  - `deviceId`: `d_` + 22 base62 characters.
  - `fileId`: `b64u` of the 32-byte HMAC (43 characters).
  - `blobId`: 64 lowercase hex characters (SHA-256 of the blob bytes).
- **Times:** RFC 3339 UTC strings (`2026-10-02T12:00:00Z`).
- **Sequence numbers:** integers. Each vault has its own counter, starting at 1.
- **Auth:** `Authorization: Bearer <token>` on every endpoint except those marked
  *public*.
- **Errors:** a non-2xx status with
  ```json
  { "error": "stale_parent", "message": "human readable", "details": { } }
  ```
  `error` is a stable machine code. `message` never contains plaintext, keys or tokens.
  A body or query parameter that fails validation returns `400 bad_request` with
  `details: {"fields": [{"loc": [...], "msg": "..."}]}` (locations and messages only, never
  the input).

| Status | `error` codes |
|---|---|
| 400 | `bad_request`, `bad_signature_format` |
| 401 | `unauthenticated`, `token_expired`, `challenge_invalid` |
| 403 | `forbidden`, `join_required`, `device_pending`, `device_revoked`, `device_locked`, `remote_only`, `user_disabled`, `vault_disabled` |
| 404 | `not_found`, `no_recovery` |
| 409 | `stale_parent`, `exists`, `keyring_version`, `vault_being_created` |
| 413 | `too_large` |
| 422 | `missing_blobs`, `hash_mismatch`, `malformed` |
| 423 | `locked` |
| 429 | `rate_limited` (with `Retry-After`) |
| 503 | `maintenance` (with `Retry-After`, section 14.1) |
| 507 | `storage_full`, `quota_exceeded` (section 12) |

The admin JSON API (section 14) also returns `409 not_disabled` and `400 confirm`.

`user_disabled` and `vault_disabled` carry `details: {"adminContact": "..."}` when the
server sets `ADMIN_CONTACT` (free text: an email address, a Slack channel, a phone
number...), and empty `details` otherwise, so the plugin can say whom to ask.

## 2. Health and the home page
`GET /health` (*public*) returns `200` once the database is open and the blob store is
reachable, and `503` with `"status": "unavailable"` otherwise. It is used by the container
healthcheck, so it stays `200` during maintenance (section 14.1):
```json
{
  "status": "ok",
  "version": "0.1.3",
  "protocol": 1,
  "maintenance": null,
  "adminContact": "ops@example.com"
}
```
- `status` is `ok`, or `maintenance` while maintenance is on.
- `maintenance` is `null`, or `{"since": "<RFC 3339>", "message": "..." | null}`.
- `adminContact` is `ADMIN_CONTACT`, or `null` when it isn't set.

`GET /` (*public*, not in the OpenAPI schema) is a short HTML page (with the admin page's strict headers)
for people who open the server's URL in a browser: the server version, what the server is,
how to connect (install the plugin, enter this URL, a username and a vault name, and create
an encryption key; creating a new vault needs the shared secret, which comes from the
administrator, and a device joining an existing vault is approved by one of its devices
instead), the administrator's contact if `ADMIN_CONTACT` is set, the status (`ok`,
or maintenance with its start time and message), and a "Health" section with the current
`GET /health` body as pretty-printed JSON (`"status": "unavailable"` included when the
database or blob store is unreachable). It never shows the shared secret, and it
works during maintenance.

`GET /metrics` (no token) returns Prometheus metrics in the text exposition format
(`text/plain; version=0.0.4`), unless the server sets `DISABLE_METRICS=TRUE`, in which case
it is `404 not_found`. It answers only clients in the server's `METRICS_ALLOWED_IPS`
(empty: loopback and private ranges); others get `403 forbidden`. It holds counts only: no label names a user, vault, device, file or
path, and requests are labelled with the route template (`/api/v1/vaults/{vault_id}/changes`),
never the raw path. It works during maintenance. The metric names are listed in
self-hosting.md 5.1.

## 3. Model: users, devices, vaults
The server tracks identity and data separately:
- **User:** a `username`, unique on the server (`[a-z0-9._-]{1,32}`, lowercase).
- **Vault:** belongs to one user and is identified by `(username, vault name)`. The vault
  name is unique per user (1 to 64 characters, NFC, trimmed, compared exactly). The server
  stores the name in clear, because it needs it to look the vault up.
- **Device:** one encryption key (the public half of an Ed25519 key, sent in OpenSSH
  `ssh-ed25519 AAAA...` form) in **one vault** of one user. A public key is unique on the
  server: it belongs to exactly one user and one vault name, and another vault needs
  another key. Several installations that share one key are a single device to the
  server. People who share a vault should each use their own key (pairing and approval,
  section 6), so each can be removed on its own. Each installation also sends a random
  `clientId` (kept in the app's local storage, so it is never synced), used only to tell
  installations apart in locks (section 11).
- **Status:** a device's `status` is its membership of its vault: `pending` until a device
  of the vault approves it, `active`, or `revoked` once removed. The devices of a vault
  are its access-control list. The keyring ([crypto.md](crypto.md) section 6) is what
  actually grants the ability to decrypt, and the two are kept in step by clients.
- **Creating device:** a new key whose vault doesn't exist yet. It is `active`, has no
  vault id and only reserves its vault name until it creates the vault (section 7.2).

Every vault endpoint (`/api/v1/vaults/{vaultId}/...`) requires the caller's device to
belong to that vault (otherwise `403 forbidden`), the vault to be enabled (otherwise
`403 vault_disabled`) and the device to be active (otherwise `403 device_pending`). The
exceptions that also accept a pending device are `POST /vaults/open` (section 7.1) and the
recovery endpoints (section 7.4).

## 4. Joining the server (shared secret)
The server is configured with a `SHARED_SECRET` environment variable. It is handed out by
whoever runs the server, through whatever channel the organisation uses. The secret is
needed only to **create a vault**: the first time a new key connects for a vault that
doesn't exist yet (and so possibly a new user). A new key for a vault that already exists
joins without it, as a pending device that an existing device of the vault approves.
Logging in later with a known key never needs it.

The plugin asks for it only when the server says it is needed (`join_required`), and
doesn't store it.

## 5. Auth

### 5.1 Challenge
`POST /api/v1/auth/challenge` (*public*)
```json
{ "username": "alice", "vaultName": "Personal", "publicKey": "ssh-ed25519 AAAA..." }
```
Response `200`:
```json
{
  "challengeId": "<b64u 16 bytes>",
  "message": "syncryption-auth@v1\norigin: https://notes.example.com\nusername: alice\nvault: Personal\nkey: SHA256:...\nnonce: <b64u 32 bytes>\nexpires: 2026-10-02T12:01:00Z\n",
  "expiresAt": "2026-10-02T12:01:00Z"
}
```
- A challenge is issued for any well-formed Ed25519 key, any valid username and any valid
  vault name, whether or not they are registered.
- `vaultName` is required and normalised like `POST /vaults/open` (section 7.1); an
  invalid name returns `400 bad_request`. The `vault` line carries the normalised name.
- `origin` is `URL` if it is set, otherwise the scheme and host the request arrived on
  (honouring `X-Forwarded-Proto`/`X-Forwarded-Host` when `BEHIND_PROXY=TRUE` and the
  request comes from an address in `TRUSTED_PROXIES`).
- The challenge is single-use and expires after 60 s.

The client must check, before signing, that `origin` equals its configured endpoint's
origin, `username`, `vault` and `key` are its own, and the message has exactly these lines
in this order. That stops a malicious server from relaying a challenge from another server.

### 5.2 Verify (log in or join)
`POST /api/v1/auth/verify` (*public*)
```json
{
  "challengeId": "...",
  "signature": "-----BEGIN SSH SIGNATURE-----\n...",
  "deviceName": "Isaacs-MacBook",
  "sharedSecret": "only when creating a vault"
}
```
The username and vault name come from the challenge.
The signature is an sshsig over `message` (UTF-8) with namespace `syncryption-auth@v1`
([crypto.md](crypto.md) section 7). The server checks, in order:
1. The challenge exists, hasn't expired and hasn't been used. It is then marked used,
   whatever the outcome.
2. The signature parses, uses namespace `syncryption-auth@v1`, and its public key equals
   the challenge's key.
3. The signature verifies. Failures in steps 1 to 3 return `401 challenge_invalid`, with
   no further detail.
4. It then looks up the key, then the username and vault name:

| Situation | `sharedSecret` | Result |
|---|---|---|
| The user exists and is disabled | ignored | `403 user_disabled` |
| Key is a device of another user or another vault name | ignored | `401 challenge_invalid` |
| Key is an active device of this user and vault | ignored | log in, `status: "active"` |
| Key is a pending device of this user and vault | ignored | log in, `status: "pending"` |
| Key is a revoked device | ignored | `403 device_revoked` |
| Key is a locked remote-only device | ignored | `403 device_locked` |
| Key unknown, the vault exists and is enabled | not needed | add the key as a **pending** device of the vault |
| Key unknown, the vault exists and is disabled | | `403 vault_disabled` |
| Key unknown, the vault doesn't exist, another new key is creating it | | `409 vault_being_created` |
| Key unknown, the vault doesn't exist | required | create the user if needed, and the key as an **active creating** device |
| Secret missing or wrong where it is required | | `403 join_required` |

The first matching row applies. A secret that is sent is always checked, even when it
isn't needed, so a wrong one returns `join_required`. A creating device has no vault yet:
it creates it with `POST /vaults` (section 7.2). Until then the vault name is reserved for
it, and another new key for the same name gets `409 vault_being_created`. A creating
device that hasn't created its vault within 24 hours is deleted, and the name is free
again.

The secret is compared in constant time. The `join_required` message is generic: "This
server needs an access secret to join. Contact your administrator." Its rate limit is
strict (section 12): only a secret that was sent and is wrong counts as a failure, so a
client that first tries without one (and then asks the user) isn't penalised.

New pending devices are rate limited: 3 per hour per client address, and 10 per hour per
vault from all addresses together (`429 rate_limited` with `Retry-After`). A key that is
already a pending device logs in again without counting. A vault has at most 5 pending
devices: adding one to a vault that already has 5 removes the pending device seen least
recently (by its last request, then the oldest), together with its sessions. A device
that waits for approval polls (section 7.1), so it stays recently seen, and abandoned
requests are removed first.

Anyone who knows a username and one of its vault names can add pending devices to that
vault without the secret. They get no access until a device of the vault approves them
(and approval shows the pairing code), and they are bounded by the auth rate limit, the
pending-device rate limits, the 5 pending devices per vault and their 24-hour expiry. They
can't hold every slot: a new key for the vault replaces a stale one, and is refused only
while the vault's hourly limit is used up. Until approved, a pending device learns only
the vault's id and name (section 7.1). The answer also tells whether such a vault exists:
a new key for a vault that doesn't exist gets `403 join_required`, which is how the client
knows to ask for the shared secret.

Response `200`:
```json
{ "token": "<b64u 32 bytes>", "expiresAt": "...", "deviceId": "d_...", "vaultId": "<uuid>", "status": "active", "created": true, "remoteOnly": false, "graceSeconds": 86400 }
```
- `created` is true when this request created the user or the device.
- `vaultId` is the device's vault, or `null` for a creating device.
- A pending device is approved by an active device of the same vault (section 6). Until
  then its token only works for `GET /api/v1/devices/self`, `POST /api/v1/vaults/open`
  and the recovery endpoints (section 7.4), and everything else returns
  `403 device_pending`. Status is checked on every request, so the same token gains access
  as soon as it is approved.
- Tokens are random, stored as `SHA-256(token)`, and expire after 1 hour, or 5 minutes for
  a remote-only device. The client logs in again on `401 token_expired`.
- `remoteOnly` is the server's copy of the device's keyring policy (section 6).
  `graceSeconds` is the vault's grace period for remote-only devices: how long one may go
  without a login before it locks ([remote-only.md](remote-only.md) section 5). The default
  is 86400 (24 hours); the administrator sets it per vault (section 14). It is 86400 for a
  creating device, which has no vault yet.

## 6. Devices
| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/v1/devices/self` | the caller's device, pending tokens allowed |
| `GET` | `/api/v1/vaults/{id}/devices` | the vault's devices |
| `POST` | `/api/v1/vaults/{id}/devices/{deviceId}/approve` | pending to active, optional body `{"remoteOnly": true}` |
| `PUT` | `/api/v1/vaults/{id}/devices/{deviceId}/policy` | `{"remoteOnly": true}` or `false`: change another active device's policy |
| `PUT` | `/api/v1/vaults/{id}/devices/{deviceId}/lock` | `{"locked": true}` or `false`: lock or unlock another remote-only device |
| `DELETE` | `/api/v1/vaults/{id}/devices/{deviceId}` | remove (revoke) |
| `PUT` | `/api/v1/vaults/{id}/devices/self/meta` | `{"meta": "<b64u>"}` or `null`: set or clear the caller's device metadata |

The vault routes need an active device of that vault. `GET .../devices` returns
`{"devices": [<device object>, ...]}`, oldest first, removed devices included. Approve,
policy, lock and remove return `200` with the device object; a device that isn't in the
vault returns `404 not_found`. Approving a removed device returns `400 bad_request`, and
approving an active one changes nothing. All four need a full (not remote-only) active
device of the vault.
`GET /devices/self` returns the device object plus `vaultId` (`null` for a creating
device), `vaultName` and `username`.

**Device object:**
```json
{
  "id": "d_...",
  "name": "MacBook",
  "publicKey": "ssh-ed25519 AAAA...",
  "fingerprint": "SHA256:...",
  "pairingCode": "XXXXX-XXXXX",
  "status": "pending",
  "createdAt": "...",
  "lastSeenAt": "...",
  "remoteOnly": false,
  "locked": false,
  "meta": null
}
```
- `lastSeenAt` is the device's last request, to within 15 minutes (a minute while it is
  pending), or `null` before its first.
- `status` is `pending`, `active` or `revoked`. A vault has at most 5 pending devices (a
  new one replaces the one seen least recently, section 5.2), and a pending device that
  isn't approved expires after 24 h.
- `pairingCode` is computed from the public key ([crypto.md](crypto.md) section 6.5). The
  approving client recomputes it from `publicKey` and never trusts the server's value.
- **Approving** is the server half of pairing. The approving client must also add the
  device to the keyring ([crypto.md](crypto.md) section 6.5). Approval can't grant
  decryption by itself, since the server never changes a keyring.
- **Removing** sets `revoked`, deletes the device's sessions and releases its locks. Any
  active device of the vault can remove any device, itself included (to replace its key),
  and rejecting a pending device is removing it. Clients then rotate the vault's keyring
  ([crypto.md](crypto.md) section 8.4). The row stays, so the key can't log in or join
  again (`403 device_revoked`). The last active device of a vault can't be removed
  (`409 exists`). Removing a device wakes the vault's long-polls, so the removed device's
  wait ends at once with `401 unauthenticated` (its session is gone), and its next login
  gets `403 device_revoked`.
- **Remote-only devices** ([remote-only.md](remote-only.md)): approving with
  `{"remoteOnly": true}` makes the device remote-only, and cuts the sessions it already has
  to 5 minutes. Without a body, or with `false`, it is a full device. The approving client
  sets the same policy in the keyring, which is what other clients trust. A remote-only
  device can't manage the vault: approving, removing (itself included), uploading a
  keyring (`PUT .../keyring`), recovery uploads and the policy and lock calls return
  `403 remote_only`.
- **Changing the policy** (`PUT .../policy`) of another active device: the client first
  uploads a keyring with the new policy, then tells the server. Making a device
  remote-only cuts its sessions to 5 minutes; making it a full device again clears its
  lock. A pending or removed device, or the caller itself, returns `400 bad_request`. The
  change wakes the vault's long-polls, which check their sessions again, and the device
  follows its new policy at its next keyring refresh.
- **Locking** (`PUT .../lock`) a remote-only device deletes its sessions, releases its
  locks and wakes the vault's long-polls, so its wait ends at once with
  `401 unauthenticated`. Until it is unlocked, its logins return `403 device_locked`. Its
  remote-only files stay locked, but nothing is deleted. Unlocking (`{"locked": false}`)
  lets it log in again. A full device, a pending or removed one, or the caller itself
  returns `400 bad_request`.
- **Device metadata** (`PUT .../devices/self/meta`): an object of at most 64 KiB that the
  device encrypts under the vault key ([crypto.md](crypto.md) section 8.5). The server
  stores it opaque and returns it as `meta` (base64url, `null` when unset) in every device
  object, so each device of the vault can read the others'. A device sets only its own;
  a remote-only device gets `403 remote_only`, a larger object `413 too_large`. Removing a
  device clears it. Setting it doesn't wake long-polls: clients read it with the device
  list. A client that syncs a vault as separate folders keeps there which folders the
  device syncs, and where.

## 7. Vaults and keyring

### 7.1 Opening a vault
`POST /api/v1/vaults/open` (pending tokens allowed)
```json
{ "name": "Personal" }
```
| Situation | Result |
|---|---|
| `name` is the device's vault | `200 {"vault": <vault object>, "status": "active" \| "pending", "membership": <same as status>}` |
| The device is creating its vault (no vault id yet) | `404 not_found`, the client then creates it (7.2) |
| Any other name | `403 forbidden` |
| `name` is the device's vault, and the vault is disabled | `403 vault_disabled` |

A device only ever opens its own vault, named in its login (section 5). A new key joining
an existing vault is already pending after verify. The plugin shows its pairing code and
polls `/vaults/open` (or `/devices/self`) until the status is `active`. `membership` is
kept for older clients. An invalid name returns `400 bad_request`.

For a pending device, only the vault object's `id` and `name` are real: `keyringVersion`
and `seq` are `0` and `createdAt` is `1970-01-01T00:00:00Z`. They are all a pending device
needs, to wait for approval or to recover the vault (section 7.4), and anyone who knows
the username and vault name can become one. Once approved, the same call returns the
vault object below.

**Vault object:**
```json
{ "id": "<uuid>", "name": "Personal", "keyringVersion": 7, "seq": 1042, "createdAt": "..." }
```

### 7.2 Endpoints
| Method | Path | Notes |
|---|---|---|
| `POST` | `/api/v1/vaults` | create: `{"id", "name", "keyring": <keyring object>}`, by a creating device |
| `GET` | `/api/v1/vaults/{id}/keyring[?version=N]` | latest, or a specific version |
| `PUT` | `/api/v1/vaults/{id}/keyring` | upload the next version |

- `POST /vaults` returns `201` with the vault object. The caller must be a creating
  device, and `name` must be the vault name it registered with (otherwise
  `403 forbidden`). A device that already has a vault, or a vault id or name that is
  taken, gets `409 exists`. On success the device belongs to the new vault. The `vaultId`
  is chosen by the client (lowercase UUIDv4, otherwise `400 bad_request`; it is also inside
  the keyring plaintext) so the first keyring can be built before the request.
- `GET .../keyring` returns the keyring object; a version that doesn't exist returns
  `404 not_found`. Remote-only devices may read it.

### 7.3 Keyring object
GET response, PUT body, and the `keyring` field of `POST /vaults`:
```json
{
  "version": 7,
  "keyring": "<b64u keyring.age>",
  "signature": "-----BEGIN SSH SIGNATURE-----...",
  "signer": "d_...",
  "recoverySigner": "ssh-ed25519 AAAA...",
  "byRecovery": false,
  "createdAt": "..."
}
```
- `POST /vaults` takes `version: 1` (otherwise `409 keyring_version` with
  `details: {"current": 0}`). `PUT` must have `version` = current + 1, otherwise
  `409 keyring_version` with `details: {"current": <current version>}`.
- `keyring` must be base64url (otherwise `400 bad_request`) and at most 1 MiB once decoded
  (otherwise `413 too_large`).
- The server checks that `signer` is the caller's device (otherwise `403 forbidden`), that
  it is active, and that the signature verifies with namespace
  `syncryption-keyring@v1` under the caller's key (otherwise `400 bad_signature_format`).
  It doesn't (and can't) check the plaintext.
- `recoverySigner` is a copy of the keyring's recovery signing key
  ([crypto.md](crypto.md) section 9), or `null` without a recovery key. Clients send it with
  every upload, and the server uses it to check recovery uploads (7.4). An invalid or
  non-Ed25519 key gives `400 bad_request`.
- `byRecovery` (responses only) is true for a version uploaded through `/recover`.
- `PUT` returns `201` with the stored keyring object and wakes the vault's long-polls
  (section 10.2). A remote-only device gets `403 remote_only`.
- Every version is kept, so clients can verify the chain
  ([crypto.md](crypto.md) section 6.4). Maximum size is 1 MiB.

### 7.4 Recovery
A device that holds the vault's recovery key adds itself when no device is left to
approve it ([crypto.md](crypto.md) section 9). Both endpoints need a device of the vault
(otherwise `403 forbidden`), and pending tokens are allowed.

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/v1/vaults/{id}/recovery` | the current keyring object |
| `POST` | `/api/v1/vaults/{id}/recover` | upload the next version, signed by the recovery key |

- Both return `404 no_recovery` if the current version has no `recoverySigner`.
- The `POST` body is a keyring object, as for `PUT .../keyring`, with `signer` the caller's
  device. The signature must verify under the current version's `recoverySigner`
  (otherwise `400 bad_signature_format`), and the upload must keep the same
  `recoverySigner` (otherwise `400 bad_request`). `version` must be current + 1
  (otherwise `409 keyring_version`).
- On success the server stores the version with `byRecovery: true`, activates the caller's
  device if it is pending, wakes the vault's long-polls and returns `201` with the keyring
  object.
- A remote-only device gets `403 remote_only` on `POST .../recover`. Uploads are limited to
  10 per minute per device (section 12).

## 8. Blobs
Blobs are encrypted chunks ([crypto.md](crypto.md) section 8.2), at most
4 MiB + 45 bytes.

| Method | Path | Notes |
|---|---|---|
| `PUT` | `/api/v1/vaults/{id}/blobs/{blobId}` | raw bytes. `201` if new, `200` if it already exists, both with `{"id", "size"}` |
| `HEAD` | `/api/v1/vaults/{id}/blobs/{blobId}` | `200` with `Content-Length`, or `404` |
| `GET` | `/api/v1/vaults/{id}/blobs/{blobId}` | raw bytes, or `404 not_found` |
| `POST` | `/api/v1/vaults/{id}/blobs/missing` | `{"ids": [...]}` returns `{"missing": [...]}`, at most 1000 ids |

- On `PUT`, the server hashes the body and returns `422 hash_mismatch` if it doesn't
  equal `blobId`, or `413 too_large` if it exceeds the limit (checked against
  `Content-Length` first, then while the body streams). A malformed `blobId` returns
  `400 bad_request`. A new blob can also be refused with `507 storage_full` or
  `507 quota_exceeded` (section 12); a blob that is already stored never is.
- Blobs are partitioned by user and vault. The store key is
  `blobs/<userId>/<vaultId>/<blobId[0:2]>/<blobId>`, using ids rather than names so a
  rename doesn't move data. The layout is the same in `LocalBlobStore` and
  `S3BlobStore`, which keeps `MIGRATE_TO_S3` and `MIGRATE_FROM_S3` straight copies.
- Blobs that no revision references are deleted by a periodic garbage collector after a
  grace period of 24 h, so an upload in progress isn't lost.

## 9. Files and revisions

### 9.1 Revision object
```json
{
  "fileId": "<43 chars>",
  "rev": 1042,
  "parentRev": 1017,
  "deleted": false,
  "meta": "<b64u encrypted metadata>",
  "blobs": ["<blobId>", "..."],
  "size": 1279,
  "device": "d_...",
  "createdAt": "..."
}
```
- `rev` is the vault sequence number assigned at commit, so it is unique in the vault and
  increases with every commit.
- `size` is the total ciphertext size (`meta` + blobs).
- `deleted` is in clear so the server can garbage collect. The encrypted metadata repeats
  it, and the client trusts only the encrypted value.

### 9.2 Endpoints
| Method | Path | Notes |
|---|---|---|
| `PUT` | `/api/v1/vaults/{id}/files/{fileId}` | commit a revision |
| `GET` | `/api/v1/vaults/{id}/files/{fileId}` | head revision |
| `GET` | `/api/v1/vaults/{id}/files/{fileId}/revs?before=REV&limit=50` | history, newest first |
| `GET` | `/api/v1/vaults/{id}/files/{fileId}/revs/{rev}` | one revision (merge base, restore) |

**Commit.** `PUT /api/v1/vaults/{id}/files/{fileId}`
```json
{ "parentRev": 1017, "deleted": false, "meta": "...", "blobs": ["..."] }
```
In a single SQLite transaction, the server:
1. Compares `parentRev` with the current head. `null` means "the file must not exist yet".
   If it doesn't match, it returns `409 stale_parent` with
   `details: {"head": <revision object>}` (`null` if the file doesn't exist), so the
   client has the remote side for its merge without another round trip.
2. Checks that every id in `blobs` exists, or returns `422 missing_blobs` with
   `details: {"missing": [...]}`.
3. Increments the vault `seq`, inserts the revision with `rev = seq`, moves the head and
   appends to the change feed.

Response `201`: the revision object. A commit wakes the vault's long-polls.

`GET .../files/{fileId}` returns the head revision, or `404 not_found` for a file that
doesn't exist. `GET .../revs/{rev}` returns `404 not_found` for a revision that doesn't
exist or belongs to another file.

Other checks, before the transaction: a malformed `fileId` or blob id, a `meta` that isn't
base64url or is empty returns `400 bad_request`. `meta` is at most 64 KiB once decoded
(`413 too_large`) and must start with
the object header (crypto.md 8.1: format `0x01`, then an epoch of at least 1), or the
server returns `422 malformed`. The server keeps the epoch for retention (9.3). A revision has at
most 10,000 blobs, and a deletion must have an empty `blobs` list (`400 bad_request`).
While the server's data volume is below its free-space reserve, a commit that isn't a
deletion returns `507 storage_full` (section 12).

`GET .../revs` returns `{"revisions": [<revision object>, ...], "more": bool}`, deletions
included. `limit` is 1 to 100 (default 50). To page back, pass the last `rev` as `before`.

Re-creating a deleted file uses the tombstone's `rev` as `parentRev`. Locks are never
checked here: they are advisory (section 11).

A revision that retention removed (9.3) returns `404 not_found`, and its blobs do too once
the garbage collector has run.

### 9.3 Retention
The server prunes old revisions once an hour, then the blob garbage collector (section 8)
deletes the blobs no revision references any more. The values are fixed:

| Rule | A revision that isn't its file's head is removed when |
|---|---|
| History | it is older than 30 days and at least 10 newer revisions of the file exist |
| Deleted files | the file's head is a deletion older than 90 days |
| Old keys | a revision of the same file under a newer epoch exists and is older than 30 days |

- The head of every file is never removed, deletions (tombstones) included, so a
  re-created file always has its `parentRev`, and a client that is behind still reaches
  the current state.
- The "old keys" rule applies even to the last 10 revisions. After a rotation (crypto.md
  8.4) a file's history starts again from its re-encrypted revision 30 days later, and a
  revoked device's copy of an old vault key no longer opens anything on the server.
- The server reads the epoch from the clear header of `meta` (crypto.md 8.1). It never
  decrypts anything.
- Retention changes only what the server keeps. Files on devices are never touched.
- The client merges a text file with diff3 against the base revision
  ([architecture.md](architecture.md) section 4.2). A merge whose base was removed falls
  back to a merge without a base, which leaves a conflict copy more often.

## 10. Change feed and long-poll

### 10.1 Changes
`GET /api/v1/vaults/{id}/changes?since=N&limit=500`
```json
{
  "changes": [ { "...revision object..." } ],
  "cursor": 1042,
  "more": false,
  "keyringVersion": 4
}
```
- `changes` lists, in ascending `rev` order, every revision with `rev > since`, including
  `meta`, so a client can apply the feed without one request per file.
- `cursor` is the highest `rev` returned (or `since` if there are none). The client stores
  it in IndexedDB after it has applied the batch.
- `since` defaults to 0. `limit` is 1 to 1000 (default 500).
- Revisions removed by retention (9.3) no longer appear. Every file's head always does,
  so a client that is behind still reaches the current state. A client that meets a
  revision that was removed meanwhile (`404`) fetches the file's head instead.
- `keyringVersion` is the vault's current keyring version. A client with an older one
  fetches the keyring before it applies the batch, so it knows a new epoch first (crypto.md
  8.4).

### 10.2 Wait (long-poll)
`GET /api/v1/vaults/{id}/wait?since=N&locksSince=M&keyringSince=K&timeout=25`
```json
{ "seq": 1042, "locksSeq": 88, "keyringVersion": 4, "changed": true }
```
- Returns as soon as vault `seq > since`, or, if `locksSince` is given, `locksSeq >
  locksSince`, or, if `keyringSince` is given, the keyring version `> keyringSince`, or
  after `timeout` seconds (0 to 25, default 25) with `changed: false`. `since` defaults
  to 0. A client that doesn't use locks (the macOS client) leaves `locksSince` out, so lock
  changes don't end its waits.
- `seq`, `locksSeq` and `keyringVersion` are the vault's current values.
- The wait wakes on commits, keyring uploads, lock changes, device removal, policy changes
  and locking, and the admin's disable, enable and maintenance switches. The session is
  checked again each time it wakes, so a device removed or locked while it waits gets
  `401 unauthenticated` at once (its session is gone), and a disabled user or vault gets
  its `403`.
- The client then calls `/changes` or `/locks` as needed and loops.
- On network errors it backs off exponentially, from 1 s up to 60 s. It also backs off
  when a sync after a wake-up didn't reach `seq`, so a failing sync doesn't spin, and when
  a wait ends early with `changed: true` but nothing the client follows has moved.
- Implemented with an in-process `asyncio.Condition` per vault. There is only one
  container, so no cross-process notification is needed.

## 11. Locks
Locks are **soft lease locks**: they warn other devices and never block a commit.

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/v1/vaults/{id}/locks` | `{"locks": [<lock object>, ...], "locksSeq": N}`, by `fileId` |
| `POST` | `/api/v1/vaults/{id}/locks/{fileId}` | acquire or renew |
| `DELETE` | `/api/v1/vaults/{id}/locks/{fileId}?clientId=...` | release |

**Lock object:**
```json
{ "fileId": "...", "device": "d_...", "clientId": "<b64u 16 bytes>", "deviceName": "Pixel", "expiresAt": "..." }
```
- The holder is the pair `(device, clientId)`, so installations that share a key still
  see each other's locks. `clientId` is 22 base64url characters (16 bytes), and a
  malformed `clientId` or `fileId` returns `400 bad_request`.
- **Acquire or renew:** body `{"clientId": "...", "ttl": 120}` (seconds, 30 to 300,
  default 120). Returns `200` with the lock object if it is free, expired or already held
  by the caller (which renews it). Returns `423 locked` with
  `details: {"lock": <lock object>}` if another holder has it. The plugin shows the
  warning and the user may edit anyway.
- **Heartbeat:** the plugin renews every `ttl / 2` while the file is open in the active
  editor. It locks only text files it can merge, releases the lock when another file
  opens or Obsidian goes to the background, and takes it again when Obsidian comes back.
- **Release:** `DELETE` with `?clientId=...`, returns `204`. It is idempotent, and only the holder can release.
- Expired locks are treated as absent and swept lazily.
- Taking a lock (not renewing one), a release, an expiry seen by the sweeper, or removing
  or locking the holding device increments the vault's `locksSeq`. Renewals don't, so they
  wake no one.

## 12. Limits and rate limiting
| Limit | Value |
|---|---|
| Blob size | 4 MiB + 45 bytes |
| `meta` size | 64 KiB |
| Keyring size | 1 MiB |
| Other request bodies | 2 MiB, checked before the body is read (`413 too_large`) |
| `/auth/*` | 10 requests/min per client address (challenge and verify together) |
| Wrong shared secrets | 5 per hour per client address, and 50 per hour from all addresses together, then `429` with `Retry-After: 3600`, to stop guessing `SHARED_SECRET`. The per-address cap refuses every attempt from that address, including the right secret. The cap over all addresses refuses only wrong or missing secrets: the right secret still creates a vault, so guessing from many addresses can't block vault creation. Wrong secrets refused by that cap still count against their address. The server logs a warning when the cap over all addresses is reached. |
| Pending devices | 5 per vault; a new one replaces the one seen least recently. They expire after 24 hours |
| New pending devices | 3 per hour per client address, and 10 per hour per vault from all addresses together, then `429` with `Retry-After` (section 5.2) |
| Challenges | single use, 60 s |
| Sessions | 1 hour; 5 minutes for a remote-only device |
| Remote-only grace period | 24 hours by default, 1 hour to 365 days per vault (section 14) |
| Creating devices | 1 per vault name; deleted after 24 hours if the vault wasn't created |
| `POST /vaults/{id}/recover` | 10 requests/min per device |
| Concurrent `/wait` per device | 2. The oldest is answered with `changed: false`. |
| `/wait` timeout | 25 s |
| Blob ids per `/blobs/missing` | 1000 |
| Blobs per revision | 10,000 |
| Unreferenced blobs | deleted 24 hours after upload, by the hourly garbage collector |
| Admin token | 5 wrong tokens per client address in 15 minutes (section 14) |
| Revision history | every revision for 30 days, at least the last 10 per file; deleted files 90 days; revisions under an old epoch 30 days after a newer one (9.3) |
| Free space on the data volume | 1 GiB kept free; below it, new blobs and commits other than deletions get `507 storage_full` |
| Vault storage quota | none by default; set per vault by the admin (section 14), then a new blob that would pass it gets `507 quota_exceeded` |

- A client address is the connecting IP (the last `X-Forwarded-For` entry with
  `BEHIND_PROXY=TRUE`, when the connection comes from an address in `TRUSTED_PROXIES`). IPv6 addresses count by their /64, since one host usually has a
  whole /64.
- There is no per-username login limit: anyone who knows a username could use it to lock
  that user's devices out, and sshsig signatures can't be guessed.
- Requests of active devices aren't rate limited otherwise. Only devices approved by the
  user reach them, and a first sync of a large vault makes many requests in a short time.
- `429` responses carry `Retry-After` in seconds.
- **Free-space reserve:** the data volume (`/data`) always holds `meta.db`, also when blobs
  go to S3, so the server checks its free space before it stores a new blob or commits a
  revision. Deletions are still accepted, so devices can keep recording them. The reserve
  is fixed and not configurable.
- **Vault quota:** counts the bytes of the vault's stored blobs, the `size` the admin page
  shows: every blob still referenced by a revision the server keeps, plus unreferenced
  blobs until the garbage collector deletes them. Old revisions count, so deleting or
  shrinking files frees space only once retention removes their revisions (9.3) and the
  next garbage collection deletes their blobs (section 8). Encrypted metadata in `meta.db`
  doesn't count. `quota_exceeded` carries `details: {"quota": <bytes>, "used": <bytes>}`.
  Uploads running at the same time are checked separately, so a vault can pass its quota by
  at most those blobs.

## 13. Versioning
- The server and the plugin have independent `x.y.z` versions.
- The API has its own integer **protocol version**, currently `1`. It goes up only on a
  breaking API change, together with the path prefix (`/api/v1`).
- Every response carries `X-Syncryption-Version: <server version>` and
  `X-Syncryption-Protocol: <protocol version>`. `/health` returns both as `version` and
  `protocol`.
- The plugin checks only the protocol version. If it differs, it refuses to sync and tells
  the user which side to update; a missing protocol header (servers before 0.1.1) means
  "update the server". A response without `X-Syncryption-Version` isn't a Vault
  Syncryption server.

## 14. Admin
The admin page is outside `/api/v1` and isn't part of the OpenAPI schema or the plugin's
API. Every route needs `ADMIN_TOKEN`.

- **Authentication:** `Authorization: Bearer <ADMIN_TOKEN>`, or (pages only) a session
  cookie from the login form: `POST /admin/login` with the form field `token` sets
  `syncryption_admin` (HttpOnly, Secure except over plain HTTP to `localhost` or a loopback
  address, SameSite=Strict, `Path=/admin`,
  12 hours). Every form posted with a cookie session carries the session's `csrf` field.
  `POST /admin/logout` ends the session. The JSON routes take only the Bearer header.
- **Rate limit:** 5 wrong tokens per client address (section 12) in 15 minutes. While the
  limit is full, every attempt from that address gets `429`, even with the right token.
  Right tokens don't count.
- **Errors:** a JSON route without a valid Bearer token returns `401 unauthenticated`; an
  unknown user or vault id returns `404 not_found`. A page without a valid session shows
  the login form (`401` after a wrong token).
- **Pages:** `GET /admin` shows the login form or the dashboard's Vaults tab (each user,
  and under each vault its devices), `GET /admin?tab=performance` the Performance tab
  (section 14.2), `GET /admin?tab=activity` the Activity tab (section 14.3),
  `GET /admin?tab=network` the Network tab (section 14.4), `GET /admin?tab=billing&month=
  YYYY-MM` the Billing tab (section 14.5);
  `POST /admin/{users|vaults}/{id}/{disable|enable|purge}` and
  `POST /admin/maintenance/{on|off}` (form field `message` for `on`) and
  `POST /admin/vaults/{id}/grace` (form field `hours`, a whole number from 1 to 8760, empty
  for the default) and `POST /admin/vaults/{id}/quota` (form field `gb`, a whole number of
  GB of 2^30 bytes from 1 to 1048576, empty for no quota) act and redirect to
  `/admin?done=<code>`; `POST /admin/network/{prune|auto-prune}` (form field `days`) and
  `POST /admin/billing/rates` (form fields `transferPerGb`, `localPerGbMonth`,
  `s3PerGbMonth`, `s3Tier1Per1k`, `s3Tier2Per10k`) redirect to `/admin?tab=network&done=<code>` and
  `/admin?tab=billing&done=<code>`.
- **JSON:**
  - `GET /admin/api/performance` returns the snapshot of section 14.2.
  - `GET /admin/api/activity` returns the totals per device of section 14.3.
  - `GET /admin/api/network`, `POST /admin/api/network`, `POST /admin/api/network/prune`,
    `GET /admin/api/network/traffic` and `GET /admin/api/network/totals`: network
    monitoring, section 14.4.
  - `GET /admin/api/billing`, `GET /admin/api/billing/months` and
    `POST /admin/api/billing/rates`: billing, section 14.5.
  - `GET /admin/api/status` returns `{"version", "protocol", "maintenance", "adminContact"}`,
    with the same values as `/health`.
  - `GET /admin/api/users` returns `{"users": [...]}`. Each user has `id`, `username`,
    `createdAt`, `lastSeenAt`, `disabled`, `vaults` (`id`, `name`, `size` in stored
    bytes, `files` (files that aren't deleted), `revisions`, `createdAt`, `lastChangeAt`,
    `disabled`, `remoteOnlyGrace` (seconds, or `null` for the default), `quota` (bytes, or
    `null` for no quota), and `devices`:
    `id`, `name`, `fingerprint`, `status`, `createdAt`, `lastSeenAt`, `remoteOnly`,
    `locked`) and `creating`
    (`[{"vaultName", "device"}]`, keys that haven't created their vault yet). Times are
    RFC 3339 or `null`.
  - `POST /admin/api/{users|vaults}/{id}/{disable|enable}` returns `204`.
  - `POST /admin/api/vaults/{id}/grace` with `{"graceSeconds": <3600 to 31536000 or null>}`
    sets the vault's grace period for remote-only devices and returns `204`. A value out of
    range returns `400 bad_request`. Devices get it at their next login.
  - `POST /admin/api/vaults/{id}/quota` with `{"quotaBytes": <1 to 2^50 or null>}` sets the
    vault's storage quota (section 12) and returns `204`; `null` removes it. A value out of
    range returns `400 bad_request`. It applies to the next upload; data already stored is
    kept, even above the new quota.
  - `POST /admin/api/{users|vaults}/{id}/purge` with `{"confirm": "<username or vault
    name>"}` returns `204`. It returns `409 not_disabled` unless the item is disabled
    first, and `400 confirm` if the name doesn't match.
- **Effect on clients:** a disabled user gets `403 user_disabled` on login and on every
  request; a disabled vault gets `403 vault_disabled` on open and on every vault request,
  and a new key can't join it. Disabling and enabling wake the vault's long-polls, so
  waiting ones answer at once. Purging deletes the blobs first, then the rows, so a
  failed purge can be run again.
- **Purging removes keys:** purging a vault also deletes all its devices (encryption keys),
  whatever their status, with their sessions, locks and challenges. The keys are unknown
  again, so they need the shared secret to create a vault (section 5.2). Purging a user
  purges each of its vaults, deletes its remaining devices (such as creating ones), then
  the user.

### 14.1 Maintenance
The administrator can pause sync for the whole server, for example to move it or restore a
backup.

- **Switch:** `POST /admin/api/maintenance/on` with an optional body
  `{"message": "back at 18:00 UTC"}` (one line, at most 500 characters, otherwise
  `400 bad_request`), and `POST /admin/api/maintenance/off`. Both return `204` and can be
  repeated: turning it on again replaces the message and keeps the start time. The
  dashboard has the same switch.
- **Storage:** a row in the `maintenance` table, so it survives a restart. The server keeps
  a copy in memory and doesn't read the table per request.
- **While on,** every request under `/api/v1` returns `503` with `Retry-After: 60` and the
  usual version headers:
  ```json
  {
    "error": "maintenance",
    "message": "The server is in maintenance, so sync is paused. It resumes by itself when maintenance ends.",
    "details": { "adminContact": "ops@example.com", "note": "back at 18:00 UTC", "since": "2026-10-05T12:00:00Z" }
  }
  ```
  `adminContact` and `note` are `null` when unset. `/`, `/health` and `/admin` keep working.
- **Long-polls:** turning maintenance on wakes every waiting `/wait`, which answers with the
  same `503` at once.
- **Clients** are expected to pause sync, show the message and the contact, and retry after
  `Retry-After`. Nothing changes on the server while it is on, so they resume where they
  stopped.

### 14.2 Performance
The Performance tab shows the server's current numbers and refreshes them on an interval
the administrator picks (1, 2, 5, 10, 30 or 60 seconds, default 5, or paused; kept in the
browser's `localStorage`).

- **Data:** `GET /admin/performance.json` (session cookie or Bearer; it changes nothing,
  so it needs no CSRF token) and `GET /admin/api/performance` (Bearer only) return the
  same snapshot with `Cache-Control: no-store`, or `401 unauthenticated`. Neither is
  counted in the request metrics. The snapshot:
  - `time`, `startedAt`: server time and process start, in Unix seconds.
  - `requests`: `[{"method", "route", "status", "count"}]`, and `durations`:
    `[{"method", "route", "buckets", "sum"}]`, where `buckets` are cumulative counts for
    each bound in the top-level `buckets` (seconds), then +Inf. Routes are templates, as
    in `/metrics`. All counts are totals since `startedAt`.
  - `process` (`cpuSeconds`, `memoryBytes`, `openFds`) and `container` (`cpuSeconds`,
    `memoryBytes`, `memoryLimitBytes`): `null` where not available.
  - `users`, `vaults`, `devices` (by status), `files`, `revisions`, `blobs`, `blobBytes`,
    `locks`, `longpolls`, `maintenance`, `gcRuns` and `gcFailures` (by task),
    `adminTokenFailures`, `sharedSecretFailures`.
  - `requestBytes`, `responseBytes` (body bytes, totals), `inFlight` (requests being
    answered, long-polls included), `loopLagSeconds` (the worst event-loop delay of the
    last 10 seconds), `disk` (`freeBytes`, `totalBytes` of the data directory's file
    system), `dbBytes` and `dbWalBytes` (`null` while the file doesn't exist),
    `prunedRevisions`, `deletedBlobs`, and `gcLastRun` (Unix seconds by task, `null`
    before the first run).
  - `s3`: `null` unless blobs are stored in S3. Else `requests`
    (`[{"operation", "result", "count"}]`), `durations` (`[{"operation", "buckets",
    "sum"}]`, cumulative counts for each bound in `s3.buckets`, then +Inf), `retries` (by
    operation), `uploadedBytes`, `downloadedBytes` (totals) and `inFlight`, the same
    numbers as the `syncryption_s3_*` metrics.
  - `litestream`: `null` unless Litestream replicates `meta.db`. Else `up` (whether its
    metrics could be read), `syncs`, `syncErrors`, `syncSeconds`, `walBytes` (WAL bytes
    written for replication), `replicaOperations` and `replicaBytes` (uploads to the
    bucket and their bytes, by operation), all totals since Litestream started, and
    `dbBytes`, `walSize`, `txid`, `diskFull`. A value is `null` while `up` is false or
    when Litestream doesn't report it.
  No value names a user, vault, device or path. Requests are counted also with
  `DISABLE_METRICS=TRUE`, which removes only `/metrics`.
- **Page:** the admin pages and `/` have one inline stylesheet, which their CSP allows by
  its SHA-256 hash (`style-src 'sha256-…'`), so no other inline style applies.
  `GET /admin/performance.js` (no login needed, static) is the Performance tab's script,
  and `GET /admin/activity.js` the Activity tab's (section 14.3); they are the only
  scripts on the admin pages, each loaded by its own tab only, whose CSP adds
  `script-src 'self'; connect-src 'self'`. It turns two snapshots into rates: requests per
  second (also by kind: file commits, `409` conflicts, blob uploads and downloads, logins,
  `401`, `429`), bytes per second, the S3 calls (per second, failures, latency, bytes,
  retries) and Litestream's replication (status, syncs, time spent syncing, WAL and
  upload throughput) in cards shown only when the snapshot has them, CPU percent, and latency percentiles interpolated within
  the histogram buckets (the overall ones leave out `/wait`). It keeps the last 60 readings
  of the main numbers and draws each as a small SVG line. A changed `startedAt` (a
  restart) starts the rates over.

### 14.3 Activity
The Activity tab lists every key that isn't revoked, and every device that made requests,
busiest first, so the administrator sees which devices, vaults and users cause load. It
refreshes on the same interval as the Performance tab (same dropdown and `localStorage`
value).

- **Data:** `GET /admin/activity.json` (session cookie or Bearer, no CSRF token) and
  `GET /admin/api/activity` (Bearer only) return, with `Cache-Control: no-store`, `{"time",
  "startedAt", "devices"}`. `devices` is `[{"deviceId", "username", "vaultName",
  "deviceName", "fingerprint", "status", "requests", "waits", "errors4xx", "errors5xx",
  "requestBytes", "responseBytes", "routes"}]`: totals since the server started, or since
  the device was first seen again after an hour without requests (the server keeps at
  most 5,000 devices). `requests` leaves out the `/wait` long-polls, counted in `waits`;
  `routes` maps `"METHOD template"` to a count. The item with `deviceId` `null` holds the
  requests without a session (login, health, the admin pages); its names are `null`, as
  they are for a device deleted since. Neither endpoint is counted. The totals are kept
  outside the metrics registry: `/metrics` names no user, vault or device.
- **Page:** `admin-activity.js` adds up the change between two answers into a tally that
  starts when the tab opens and lasts until it is closed or reloaded; a device the server
  dropped keeps its tally, and after a restart the new totals count as the change. Rows
  can be grouped by device, vault or user (kept in `localStorage`) and are sorted by
  requests, then bytes, then waits. Columns: user, vault, device (name, short fingerprint,
  pending), requests, requests per second over the last interval, waits, errors (4xx and
  5xx), bytes received and sent, and the top route.

### 14.4 Network
Network monitoring records the server's traffic over time, so the administrator can find
which device, vault or user drives it, and the Billing tab (section 14.5) bills the
outbound bytes. It is always on.

- **What is counted:** per minute and per source: `web_in` and `web_out` (each request's
  body plus its request or status line and headers, as the app sees them: no TLS),
  `requests`, and `s3_in`, `s3_out` (object bytes downloaded from and uploaded to the S3
  bucket) and `s3_ops` (S3 calls). A source is a device, from its session, or one of
  `anonymous` (requests without a session: logins, `/health`, anything else), `admin`
  (`/admin` pages and API), `metrics` (`/metrics`), `server` (S3 calls outside requests:
  the hourly cleanup) and `litestream` (its replica operations and bytes, from its metrics,
  sampled every 15 seconds). An S3 call counts for the request that made it. Every request
  is counted, also the admin page's own polling and `/metrics`.
- **Storage:** `netmon.db`, an SQLite file beside `meta.db`, created at the first start.
  Litestream doesn't replicate it. The counters are written every 15 seconds, with each
  device's user, vault and device names, its user and vault ids, the client (`macOS
  client`, `Obsidian` or `Other`, from its `User-Agent`) and that header, so the history
  outlives a removed device. The same writes add each vault's `web_out` to an hourly total
  per vault (`''` for traffic without a vault), for billing. Each run of the server is a
  period (`start`, `end` in Unix seconds, `end` `null` for the current one); a period a
  crash left open ends at its last minute with data.
- **Deleting:** the minutes older than a number of days (0 deletes everything) are deleted
  on request, or every hour once the administrator sets a number of days (1 to 3650). The
  hourly totals per vault (outbound bytes and tier 1 and tier 2 S3 requests, section
  14.5) are kept. The file's free pages are given back after each
  deletion.
- **Settings:** `POST /admin/api/network` with `{"autoPruneDays": <1 to 3650>}` or
  `{"clearAutoPrune": true}` returns `204`. `POST /admin/api/network/prune` with
  `{"olderThanDays": <0 to 3650>}` returns `{"deletedRows"}`. A value out of range returns
  `400 bad_request`. On a demo server both return `403 demo`.
- **Status:** `GET /admin/api/network` returns `{"since", "autoPruneDays",
  "bytes", "rows", "oldest", "newest", "periods"}`: `bytes` is the size of `netmon.db`
  with its `-wal` and `-shm` files, `oldest` and `newest` bound the recorded minutes.
- **Data:** `GET /admin/network.json` (session cookie or Bearer, no CSRF token) and
  `GET /admin/api/network/traffic` (Bearer only) take `group` (`device`, `vault`, `user`
  or `client`), `filter` (a group key from an earlier answer, or a source name), `start`
  and `end` (Unix seconds; default: all recorded time up to now) and return, with
  `Cache-Control: no-store`, `{"status", "time", "group", "filter", "filterLabel",
  "start", "end", "step", "times", "series", "totals", "summary", "periods"}`. `step` is
  the bucket length in seconds (60 up to a week, so that there are at most 360 buckets),
  `times` the bucket starts, and `series` the 8 busiest groups plus `other`, each with
  `key`, `label` and the bytes per bucket in `web_in`, `web_out`, `s3_in` and `s3_out`.
  `totals` holds every group's sums over the range, busiest (most bytes) first, with
  `key`, `label`, `source`, the names that apply to the group (`username`, `vaultName`,
  `deviceName`, `client`) and every counter. `summary` holds the sums for the windows
  `hour`, `day`, `week` (7 days), `month` (30 days) and `all`. Group keys are
  `device:<deviceId>`, `vault:<vaultId>`, `user:<userId>`, `client:<client>`, or the
  source name for traffic without a device. An unknown group or filter returns
  `400 bad_request`.
- **Totals by period:** `GET /admin/network-totals.json` and `GET /admin/api/network/totals`
  take `group`, `filter`, `period` (`hour`, `day`, `week` from Monday, or `month`), `tz`
  (an IANA time zone, default `UTC`; else `400 bad_request`) and `before` (Unix seconds,
  default now), and return `{"period", "tz", "periods", "more"}`: up to 24 periods ending
  before `before`, newest first, back to the oldest recorded minute, each with `start`,
  `end`, every counter and `groups` (its 20 busiest groups, as in `totals`). `more` is true
  when older data exists; the next page takes the last period's `start` as `before`.
- **Page:** `GET /admin/network.js` (no login needed, static) is the tab's script. The tab
  shows the status and the deletion forms (none on a demo server), then a
  range (last hour, 6 hours, 24 hours, 7 days, 30 days, month to date from the 1st in the
  browser's time zone, or all) and grouping (kept in
  `localStorage`), the summary, a stacked area graph per counter in bytes per second with
  stretches outside every period shaded and a tooltip per bucket, a diagram of the range's
  totals (client, server and S3 boxes with web in and out between the first two, and the
  bytes uploaded to and downloaded from S3 with the S3 calls between the last two, all
  traffic or only the filtered group's), the range totals (a click shows only that group), and the totals by period in the browser's time zone (a
  click lists the period's groups). It refreshes every 30 seconds.

### 14.5 Billing
The Billing tab estimates what the server would cost on AWS per calendar month (UTC, from
the 1st to the last day), by user and vault, so the administrator can see who drives the
cost.

- **Charges:** outbound transfer to clients per GB (`web_out` of section 14.4, from the
  hourly totals per vault), stored blobs per GB-month, on the server's disk (EBS) or in
  S3, depending on where blobs were stored, and S3 requests in AWS's two tiers,
  from the same hourly totals. Tier 1 is PUT, COPY, POST and LIST, tier 2 GET, HEAD and
  the rest; DELETEs are free and not counted. Each attempt of a call the blob store
  retried counts. Litestream's own metrics count only its uploads (tier 1), so its LISTs
  and GETs are estimated from its schedule in `litestream.yml`: an L0 retention check
  LISTs L0 every 5 minutes; a compaction (at most once per level interval, 5 minutes,
  1 hour and 24 hours, when its source level has new files) LISTs its source level and,
  above L1, GETs each new file (L1 reads L0 from the local disk); and the daily snapshot
  LISTs the snapshots and each level to enforce retention.
  Traffic to and from S3 isn't charged. A GB is 2^30 bytes. Defaults: $0.09 per GB out,
  $0.08 per GB-month on disk, $0.023 per GB-month in S3, $0.005 per 1000 tier 1 and
  $0.004 per 10,000 tier 2 requests (AWS us-east-2, as its bill states them).
- **Storage samples:** at the start of every hour (and a minute after the server starts)
  the server writes each vault's stored blob bytes (`blob_bytes`, section 12) and the
  size of its own files on the disk (`meta.db`, `netmon.db`, the TLS certificates) to
  `storage_samples` in `meta.db`, with the vault's user and names in `billing_vaults`.
  A sample holds until the next one, also across a restart; a vault missing from a sample
  (purged) holds nothing from then on. GB-months are the bytes times the seconds they
  were held, divided by 2^30 and by the seconds of the month, as AWS prorates. The
  current month counts up to now.
- **Server line:** outbound traffic and S3 requests without a vault (no session, the admin
  page, `/metrics`, the hourly cleanup, Litestream, devices of a vault no longer known) and
  the server's own files. It is
  charged to no user.
- **Rates:** `POST /admin/api/billing/rates` with `{"transferPerGb", "localPerGbMonth",
  "s3PerGbMonth", "s3Tier1Per1k", "s3Tier2Per10k"}` (dollars, 0 to 1000; a request rate
  left out is its default; else `400 bad_request`; `403 demo` on a demo
  server) returns `204`. Rates apply from the moment they are set; each month is billed
  at the rates in force at its end (now, for the current month), so a change doesn't
  change past months.
- **A month:** `GET /admin/api/billing?month=YYYY-MM` (default: the current month; a
  future or malformed month returns `400 bad_request`) returns `{"month", "start", "end",
  "current", "rates", "monitoredSeconds", "elapsedSeconds", "users", "server", "total"}`.
  `monitoredSeconds` is how much of the month's `elapsedSeconds` network monitoring
  recorded (while the server ran). `users` is `[{"userId", "username", "vaults", ...}]`
  sorted by name, each vault `{"vaultId", "vaultName", ...}`, and every line (vault, user,
  `server`, `total`) has `transferBytes`, `transferCost`, `localGbMonths`, `s3GbMonths`,
  `storageCost`, `s3Tier1Requests`, `s3Tier2Requests`, `requestCost` and `total`, in
  dollars (the requests are counts). A user's line adds up its vaults; `total` adds
  up the users and the server.
- **Months:** `GET /admin/api/billing/months` returns `{"months", "rates"}`: the months
  from the first sample or outbound hour to now, newest first (at most 24), each with
  `month`, `current`, `monitoredSeconds`, `elapsedSeconds` and its total line, and the
  current rates.
- **Page:** the rates, one per line with what each covers, and notes on how the costs
  are estimated, in a section folded by default (a form, read-only on a demo server), the months table (each links to
  its month) and the selected month: each user's line with its vaults below, the server
  line and the total.
