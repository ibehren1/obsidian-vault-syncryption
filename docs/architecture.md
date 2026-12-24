# Vault Syncryption Architecture

The wire format is in [protocol.md](protocol.md), the endpoint reference in
[api.md](api.md), the crypto in [crypto.md](crypto.md) and remote-only devices in
[remote-only.md](remote-only.md).

## 1. Overview
```mermaid
flowchart LR
    subgraph client["Obsidian (desktop / mobile)"]
        direction TB
        plugin["Vault Syncryption plugin"]
        ui["settings / pairing UI"]
        engine["sync engine"]
        crypto["crypto (age, XChaCha)"]
        idb[("IndexedDB state")]
        adapter["Vault API (notes) and<br/>vault.adapter (configDir)"]
        secret[("SecretStorage (encryption key)")]
        plugin --- ui & engine
        engine --- crypto & idb & adapter
        crypto --- secret
    end

    subgraph container["Container"]
        direction TB
        caddy["Caddy (:443, Let's Encrypt)<br/>none when BEHIND_PROXY=TRUE"]
        app["uvicorn + FastAPI (:8000 / :8080)<br/>auth · vaults · files · locks"]
        db[("SQLite /data/meta.db")]
        blobs["BlobStore<br/>local | S3"]
        caddy --> app
        app --> db & blobs
    end

    engine -- HTTPS --> caddy
    db -. Litestream .-> s3db[("s3://bucket/litestream")]
    blobs --> blobdest[("./data/blobs or<br/>s3://bucket/blobs")]
```
Everything the plugin sends is already encrypted, except the routing metadata listed in
[crypto.md](crypto.md) section 1. The server stores, orders and relays. It never merges
and never decrypts.

## 2. Backend (`backend/`)
Python 3.12, managed with uv. Package `syncryption_server` under `backend/src/`.

| Module | Responsibility |
|---|---|
| `app` | `create_app` factory (lifespan opens the database and blob store and loads the maintenance flag), hourly cleanup task (expired challenges, sessions and pending keys, then retention, then blob GC), `/health`, `/metrics` (unless `DISABLE_METRICS`; only for clients in `METRICS_ALLOWED_IPS`), the HTML `/` page, the icons `/` and `/admin` link (`static/`), version headers, the maintenance `503` for `/api/v1` |
| `config` | parses and validates `BEHIND_PROXY`, `TRUSTED_PROXIES`, `URL`, `S3_*` (including the optional `S3_ENDPOINT`), `MIGRATE_TO_S3`, `MIGRATE_FROM_S3`, `SHARED_SECRET`, `ADMIN_TOKEN`, `ADMIN_CONTACT` (optional, one line, shown on `/`, in `/health` and in disabled and maintenance errors), `DISABLE_METRICS`, `METRICS_ALLOWED_IPS` |
| `db` | SQLite connection (WAL mode), schema migrations (`PRAGMA user_version`), `BEGIN IMMEDIATE` transaction helper |
| `errors` | `ApiError` and the handlers that turn every error into the protocol's `{error, message, details}` shape |
| `encoding` | `b64u`, RFC 3339 times, id formats |
| `sshkeys` | devices' encryption keys (Ed25519 public keys in OpenSSH format): parsing, fingerprints, pairing codes, sshsig verification |
| `state` | per-app state: settings, database, blob store, clock, rate limiter, long-poll notifier, blob locks, the in-memory copy of the maintenance flag, metrics |
| `metrics` | Prometheus collectors in a per-app registry, the request middleware (labels by route template), the `/metrics` rendering, which counts users, vaults, keys, files, revisions, blobs and locks in SQLite at each scrape, the container's memory and CPU read from its own cgroup v2 files, and, with S3, the bucket calls by operation and result, their duration, retries and bytes, plus Litestream's own metrics, read from its listener on `127.0.0.1:9091` (the entrypoint passes the address in `SYNCRYPTION_LITESTREAM_METRICS` while Litestream replicates) and passed on unchanged; also the request totals per device for the admin Activity tab, kept outside the registry (the device comes from authentication through the request scope) |
| `auth` | challenges, sshsig verification, joining with `SHARED_SECRET`, session tokens (5 minutes for a remote-only device, so each login renews its lease), the grace period sent at login, refusing locked devices and keeping remote-only devices out of the vault's management calls |
| `devices` | the vault's keys (devices): list, approval (with the remote-only flag), removal, policy changes, locking and unlocking remote-only devices, `/devices/self` |
| `vaults` | open/create the key's vault by name, keyring versions, recovery |
| `storage` | `BlobStore` protocol, `LocalBlobStore`, `S3BlobStore` (which counts and times its bucket calls for `metrics`) |
| `blobs` | blob upload, download and `missing`, and the garbage collector |
| `retention` | hourly pruning of old revisions (protocol.md 9.3) |
| `sync` | revision commits with the `parentRev` check, history, change feed, long-poll |
| `locks` | lease locks and `locksSeq` |
| `admin` | `/admin` page and `/admin/api` (token, session cookie and CSRF, user and vault listing, disable, enable, purge, maintenance mode, each vault's remote-only grace period and storage quota, the Performance tab with its snapshot JSON and `static/admin-performance.js`, the Activity tab with its totals per device and `static/admin-activity.js`, the Network tab with `static/admin-network.js`, the Billing tab) |
| `billing` | the Billing tab's estimates: hourly samples of each vault's stored bytes and the server's own files into `storage_samples` (meta.db), the rates and their history, and per calendar month (UTC) the outbound transfer, GB-months and tier 1 and tier 2 S3 requests per vault, user and server line |
| `netmon` | network monitoring for the admin Network tab: an outermost ASGI middleware that counts each request's bytes (bodies, request and status lines, headers) by device or source, the S3 store's bytes per call attributed through a context variable to the request that made it (`server` outside requests), Litestream's replica bytes from its metrics; per-minute counters written every 15 s to `/data/netmon.db` (a separate SQLite file that Litestream doesn't replicate, with device, vault and user names copied in), hourly outbound bytes and tier 1 and tier 2 S3 requests per vault for billing (each attempt of a blob store call, by operation; DELETEs free; Litestream's uploads plus the LISTs and GETs `litestream` estimates), the queries behind the graphs, range and period totals, and pruning by age |
| `litestream` | Litestream's schedule in `litestream.yml` (sync every 30 s, L0 retention check every 5 min, compaction levels at 5 min, 1 h and 24 h) and the estimate of the S3 requests it makes but doesn't count in its metrics |
| `migrate` | `MIGRATE_TO_S3` and `MIGRATE_FROM_S3` one-shot copies, run by the entrypoint before serving |
| `__main__` | the entrypoint's commands: `check`, `check-data`, `render`, `migrate`, `health`, `openapi` (the schema `npm run api-types` reads) and `apidocs` (generates `docs/api.md`) |

### 2.1 Data model (SQLite)
```mermaid
erDiagram
    users ||--o{ devices : has
    vaults ||--o{ devices : keys
    users ||--o{ vaults : owns
    devices ||--o{ sessions : has
    vaults ||--o{ keyrings : versions
    devices ||--o{ keyrings : signs
    vaults ||--o{ files : contains
    files ||--o{ revisions : history
    revisions ||--|{ revision_blobs : chunks
    blobs ||--o{ revision_blobs : referenced_by
    vaults ||--o{ blobs : stores
    files ||--o| locks : leased_by

    users {
        text id PK
        text username UK
        int created_at
        int disabled_at "set by the admin page"
    }
    devices {
        text id PK
        text user_id FK
        text vault_id FK "null while the key creates its vault"
        text vault_name
        text public_key UK "one vault per key"
        text name
        text status "pending, active or revoked"
        int created_at
        int last_seen_at
        bool remote_only "the server's copy of the keyring policy"
        bool locked "locked by another device"
    }
    sessions {
        text token_hash PK
        text device_id FK
        int expires_at
    }
    challenges {
        text id PK
        text username
        text vault_name
        text public_key
        text message
        int expires_at
        bool used
    }
    vaults {
        text id PK
        text user_id FK
        text name "UNIQUE(user_id, name)"
        int seq
        int locks_seq
        int keyring_version
        int created_at
        int disabled_at "set by the admin page"
        int remote_only_grace "null for the default (24 h)"
    }
    keyrings {
        text vault_id PK, FK
        int version PK
        blob keyring
        text signature
        text signer FK
        text recovery_signer "crypto.md 9"
        bool by_recovery
        int created_at
    }
    files {
        text vault_id PK, FK
        text file_id PK
        int head_rev
    }
    revisions {
        text vault_id PK, FK
        int rev PK
        text file_id FK
        int parent_rev
        bool deleted
        blob meta
        int size
        text device_id FK
        int created_at
        int epoch "from the meta header, for retention"
    }
    revision_blobs {
        text vault_id PK, FK
        int rev PK, FK
        int idx PK
        text blob_id FK
    }
    blobs {
        text vault_id PK, FK
        text blob_id PK
        int size
        int created_at
    }
    locks {
        text vault_id PK, FK
        text file_id PK, FK
        text device_id FK
        text client_id
        int expires_at
    }
    admin_sessions {
        text token_hash PK
        text csrf
        int expires_at
    }
    join_attempts {
        text ip "rate limiting for SHARED_SECRET failures"
        int at
    }
    maintenance {
        int id PK "always 1: the row exists while maintenance is on"
        int since
        text message "shown to users, or null"
    }
    storage_samples {
        int hour PK "every hour, for billing"
        text vault_id PK "empty for the server's own files"
        text store "local or s3"
        int bytes
    }
    billing_vaults {
        text vault_id PK
        text user_id
        text username
        text vault_name
    }
    billing_rates {
        int since PK
        real transfer_gb
        real local_gb_month
        real s3_gb_month
        real s3_tier1_1k
        real s3_tier2_10k
    }
```
- A device row is one key in one vault (`devices.vault_id`); its `status` is its access to
  the vault, so there is no separate membership table.
- The `revisions` table is the change feed: `rev` is the vault `seq`, so
  `WHERE vault_id = ? AND rev > ? ORDER BY rev` is the feed query.
- A commit is one `BEGIN IMMEDIATE` transaction: check the head, check the blobs, bump
  `vaults.seq`, insert the revision, move `files.head_rev`. SQLite serialises writers,
  which gives a total order per vault without extra locking.

```mermaid
sequenceDiagram
    participant C as Client
    participant A as FastAPI
    participant D as SQLite (writer thread)
    participant N as Long-poll notifier
    C->>A: PUT /files/{fileId} {parentRev, meta, blobs}
    A->>D: BEGIN IMMEDIATE
    D->>D: head == parentRev?
    alt head has moved
        D-->>A: rollback
        A-->>C: 409 stale_parent {head}
    else blobs missing
        D-->>A: rollback
        A-->>C: 422 missing_blobs {missing}
    else
        D->>D: seq += 1, insert revision (rev = seq), move head_rev
        D-->>A: COMMIT
        A->>N: notify vault
        A-->>C: 201 revision
    end
```
- Ids are text: UUIDv4 for users and vaults, `d_...` for devices. Times are integer Unix
  seconds.
- The schema version is `PRAGMA user_version`, currently 14. An empty database is created
  at the current version; a database at version 5 to 13 is migrated step by step, each step
  in its own transaction. Versions 1 to 4 come from servers before 0.1.4 (one key for every
  vault of a user) and aren't migrated: the server and the entrypoint's `check-data` refuse
  them with a message to delete the data.
- `maintenance` and `admin_sessions` stand alone. The app reads `maintenance` at startup and
  then keeps it in memory; only the admin routes change it (protocol.md 14.1). The billing
  tables (protocol.md 14.5) have no foreign keys, so a purged vault's history stays.
- There is one `sqlite3` connection for writes, used only from one dedicated database
  thread: a handler runs its queries with `await db.run(fn)`. Each stretch of queries that
  must be consistent is one `fn`, and the thread runs them one at a time, so nothing
  interleaves inside one. Work that only reads uses `await db.read(fn)` instead: five
  threads, each with its own read-only connection, run beside the writer, each `fn` in one
  read transaction, so it sees one snapshot of everything committed before it started.
  Authentication reads the session on a reader and updates `last_seen_at` on the writer
  only when it is due: every 15 minutes, every minute for a pending device (each write is
  a change Litestream uploads). Using a connection on the event loop thread, or `transaction()` in
  `read`, raises an error. Nothing is
  awaited inside a transaction; notifications, blob I/O and blob locks stay on the loop,
  between the `fn`s.

### 2.2 Blob store
```python
class BlobStore(Protocol):
    async def put(self, key: str, data: bytes) -> None: ...
    async def get(self, key: str) -> bytes: ...
    async def exists(self, key: str) -> bool: ...
    async def size(self, key: str) -> int | None: ...
    async def delete(self, key: str) -> None: ...
    def iter_keys(self, prefix: str = "") -> AsyncIterator[str]: ...
```
- Key: `blobs/<userId>/<vaultId>/<blobId[0:2]>/<blobId>`, identical in both stores.
- `LocalBlobStore` writes to a temporary file in the same directory, `fsync`s it and
  renames it into place, so a crash never leaves a partial blob under its final name.
- `S3BlobStore` uses `aioboto3`. The region comes from `GetBucketLocation` at startup. With
  `S3_ENDPOINT` set and a provider that doesn't implement it, the region is `us-east-1`.
- Blob rows are written after the store write succeeds, so a blob row always means the
  bytes are there.
- The garbage collector deletes blobs that no revision references and that are older than
  24 h: first the row, then the stored object. Uploads and the collector take the same
  per-blob lock, so an upload that arrives during collection is never half deleted.
- The collector works from the database only: it selects unreferenced `blobs` rows and
  deletes each object by its key. It never lists the store. Before it runs, `retention`
  removes old revisions (protocol.md 9.3), which is what makes their blobs unreferenced.
  Listing is used only by an admin purge (the vault's own prefix) and by `MIGRATE_TO_S3` and
  `MIGRATE_FROM_S3`.
  Capacity and growth are described in [scaling.md](scaling.md).

### 2.3 Long-poll
Each vault has an `asyncio.Condition`. A commit or lock change notifies it after the
transaction commits. `/wait` re-checks `seq`/`locksSeq` under the condition before
waiting, so no wake-up is lost. There is one container and one uvicorn worker, so this
in-process mechanism is enough. Turning maintenance on notifies every vault's condition,
and `/wait` then answers with the maintenance `503`. Locking a device or removing its key
wakes its `/wait`, which then finds the session gone.

```mermaid
sequenceDiagram
    participant W as Device A (/wait)
    participant S as Server (vault Condition)
    participant P as Device B (commit)
    W->>S: GET /wait?since=N&locksSince=M
    S->>S: seq > N or locksSeq > M?
    alt already newer
        S-->>W: 200 {seq, locksSeq, changed: true}
    else
        S->>S: wait on the Condition (at most 25 s)
        P->>S: PUT /files/... (commits)
        S->>S: notify after the transaction commits
        S-->>W: 200 {seq, locksSeq, changed: true}
    end
    Note over W,S: A timeout answers changed: false. Maintenance answers 503.
```

## 3. Container (`backend/Dockerfile`, `backend/entrypoint.sh`)
The image is built in three stages: a `ghcr.io/astral-sh/uv` stage that installs the
locked dependencies into `/app/.venv`, the Litestream 0.5.21 release binary (checked
against a pinned SHA-256) and the Caddy 2.11.9 binary from the official image (pinned by digest). The runtime
is `python:3.12-slim-bookworm`. The entrypoint uses small commands from
`python -m syncryption_server` (`check`, `check-data`, `render`, `migrate`, `health`), so
the environment rules live in one place (`config.py`).

```mermaid
flowchart TD
    check["check: validate the environment"] -->|error| exit1["exit with a message"]
    check --> render["render: Caddyfile and litestream.yml into /run/syncryption"]
    render --> s3q{"S3_* set?"}
    s3q -- yes --> restore["litestream restore<br/>-if-db-not-exists -if-replica-exists"]
    s3q -- no --> checkdata
    restore --> checkdata["check-data: refuse old or stale data"]
    checkdata -->|error| exit1
    checkdata --> migq{"MIGRATE_TO_S3 or<br/>MIGRATE_FROM_S3?"}
    migq -- yes --> migrate["migrate: copy and verify every blob"]
    migrate -->|failure| exit1
    migq -- no --> proxyq
    migrate --> proxyq{"BEHIND_PROXY?"}
    proxyq -- FALSE --> caddy["uvicorn on 127.0.0.1:8000<br/>+ Caddy on 80/443"]
    proxyq -- TRUE --> plain["uvicorn on 0.0.0.0:8080"]
    caddy & plain --> lsq{"blobs in S3?"}
    lsq -- yes --> ls["run under litestream replicate -exec"]
    lsq -- no --> run["run directly"]
    ls & run --> sup["supervise with wait -n"]
```

1. `check` validates the environment (the rules are in [self-hosting.md](self-hosting.md)
   section 2), prints a one-line summary without secrets, and exits with a clear message
   on any error.
2. `render` writes the generated config into `/run/syncryption`: a `Caddyfile` when
   `BEHIND_PROXY=FALSE` (`admin off`, certificates in `/data/caddy`, `reverse_proxy` to
   uvicorn) and a `litestream.yml` when S3 is enabled. Credentials are not written to
   disk: the file refers to `${S3_ACCESS_KEY}` and `${S3_SECRET_KEY}`, which Litestream
   expands when it loads it. It also sets Litestream's metrics listener to
   `127.0.0.1:9091`, reachable only inside the container.
3. If the `S3_*` variables are set (also with `MIGRATE_FROM_S3=TRUE`): `litestream restore
   -if-db-not-exists -if-replica-exists`, so a new host can be rebuilt from the bucket.
4. `check-data` stops the container if `meta.db` was written by a server before 0.1.4
   (section 2.1), or if the `S3_*` variables are set with both migration variables
   `FALSE` while `/data/.migrated_from_s3` exists (the bucket is stale after a move off
   S3).
5. If `MIGRATE_TO_S3=TRUE` or `MIGRATE_FROM_S3=TRUE`: run the migration and stop on
   failure. The server is not listening yet, so clients see connection errors and back
   off. Moving off S3 copies every blob in the bucket to `/data/blobs`, checking each
   against its SHA-256 key, then removes Litestream's local state (`/data/.meta.db-litestream`)
   and writes `/data/.migrated_from_s3`; moving to S3 writes `/data/.migrated_to_s3`. Each
   removes the other's marker.
6. Start the app:
   - `BEHIND_PROXY=FALSE`: uvicorn on `127.0.0.1:8000` with `--proxy-headers
     --forwarded-allow-ips 127.0.0.1` (so client IPs come from Caddy), and Caddy in front
     on 80/443.
   - `BEHIND_PROXY=TRUE`: uvicorn on `0.0.0.0:8080` with `--no-proxy-headers`. The app
     reads `X-Forwarded-*` itself, and only from peers in `TRUSTED_PROXIES`.
   - With blobs in S3, everything runs under `litestream replicate -exec`, so the database
     is replicated while the app runs and Litestream stops when the app does.
     `litestream.yml` slows Litestream's S3 polling down from its defaults: new WAL pages
     are uploaded every 30 s, the L0 retention check runs every 5 min, and the compaction
     levels every 5 min, 1 h and 24 h. The app
     gets `SYNCRYPTION_LITESTREAM_METRICS=127.0.0.1:9091` and adds Litestream's metrics
     to `/metrics` and the admin page. With
     `MIGRATE_FROM_S3=TRUE`, blobs are served from `/data` and Litestream doesn't run.
7. The entrypoint supervises the processes with `wait -n`: if uvicorn or Caddy exits, the
   other is stopped and the container exits with an error. `docker stop` (SIGTERM) shuts
   everything down cleanly and exits 0.

The healthcheck runs `python -m syncryption_server health`, a GET of `/health` on the
local uvicorn port. It stays `200` during maintenance, so pausing sync never marks the
container unhealthy.

`backend/container-checks.sh` builds the image, checks that bad environments are refused,
starts a container behind a proxy, runs `tests/test_container.py` inside it, and checks a
clean stop. CI runs it in the `container` job.

## 4. Plugin (`client-obsidian-plugin/`)
| Module | Responsibility |
|---|---|
| `main`, `compat`, `device` | plugin lifecycle, commands, ribbon icon and status bar, pause and resume, event wiring, the first-sync confirmation, the `SecretStorage` check, the default device name |
| `settings`, `keys`, `ui` | settings tab: endpoint, username, vault name, device name, encryption key generation (the key goes to `SecretStorage`), the device's and the vault's exclude lists. Join, passphrase, pairing, approval, first-sync and reload dialogs, the recovery key dialog, file history and restore, the status window (`ui/status`), the icons (`ui/icon`), the remote-only compliance report (`ui/compliance`) |
| `obsidian` | `requestUrl` transport, and the `VaultFs` over the Vault API |
| `crypto` | OpenSSH key parser/writer, age `ssh-ed25519` recipient/identity, sshsig, keyring, file and metadata objects, path and key derivation (`kdf`), sealing under a remote-only device's local key (`local`, crypto.md 11) |
| `api` | typed client over a `Transport` (`requestUrl` in the plugin, `fetch` in tests). `src/api/schema.ts` is generated from the server's OpenAPI with `npm run api-types` (CI checks it is current) |
| `sync` | vault session (login, join, create or open the vault, pairing, keyring pinning), sync engine, scanner, merge, conflict copies, path filter, file encryption (`cipher`), the `VaultFs` over `vault.adapter` for the config folders and `SplitFs`, which sends hidden paths there and the rest to the Vault API, lock manager, long-poll loop |
| `store` | IndexedDB (`idb`, behind the `SyncStore` interface in `state`): cursor, path table, outbox, pinned keyring. On a remote-only device, the sealed content hashes (`sealed`) and the store of sealed file content in chunks (`entries`) |
| `remote` | remote-only devices ([remote-only.md](remote-only.md)): the wrapped `vault.adapter` that serves sealed content behind zero-byte stubs (`stub-adapter`), the `VaultFs` that reports the real size and times of those files (`stat-fs`), the lease, the wipe on removal and the Obsidian wiring (`remote-only`), and the compliance report (`compliance`) |

### 4.1 Local state (IndexedDB)
One database per Obsidian vault and remote vault: `syncryption-<installId>-<vaultId>`. The
install id is a random UUID in `app.saveLocalStorage`, which Obsidian keeps per vault, so
two local vaults never share state. If the stored vault id doesn't match, the database is
cleared.

| Store | Contents |
|---|---|
| `meta` | `cursor`, `vaultId`, pinned keyring `keyringPin` `{version, sha256}`, `deferred` (remote revisions held back until the end of a pull, see 4.2), `failed` (remote revisions that couldn't be written here, tried again on every pull) |
| `files` | `path → {fileId, rev, deleted, sha256, size, mtime}`: the last synced state of each file |
| `outbox` | `path → {path, id, queuedAt}`, one entry per path. Whether it is an upload or a deletion is decided when it is pushed, from the file on disk. A push removes the entry only if its `id` is unchanged, so a change made during the push is not lost |

A remote-only device ([remote-only.md](remote-only.md) section 7) stores `files.sha256`
sealed under its local key, and the content of its notes and attachments in a second
database, `syncryption-<installId>-<vaultId>-remote`.

There is no store of merge bases: the base is the synced revision, fetched from the server
with `GET /files/{fileId}/revs/{rev}` when a merge needs it. A merge therefore needs the
server, which a merge always does anyway (it starts from a remote change).

### 4.2 Sync loop
```mermaid
flowchart TD
    unlock["unlock key (SecretStorage)"] --> login --> open["open vault"]
    open --> keyring["fetch and verify keyring"]
    keyring --> first{"first sync here?"}
    first -- "yes: the user confirms" --> policy
    first -- no --> policy["apply the remote-only policy"]
    policy --> pull0["pull (changes since cursor)"]
    pull0 --> scan["scan local files"] --> push0["push outbox"]
    push0 --> wait["wait (long-poll)"]
    wait --> pull["pull"] --> push["push"] --> wait
```
```mermaid
flowchart TD
    subgraph pull["Pull: each change since the cursor"]
        direction TB
        dec["decrypt and check the metadata"] -->|fails| skip["skip with a warning"]
        dec --> hash["hash the local file"]
        hash --> same{"same content<br/>as remote?"}
        same -- yes --> adopt["adopt without a write"]
        same -- no --> local{"local unchanged<br/>since last sync?"}
        local -- yes --> write["write the remote version"]
        local -- no --> merge1["merge"]
        write -->|write fails| failed["keep in meta.failed,<br/>retry on every pull"]
    end
    subgraph push["Push: each outbox entry"]
        direction TB
        stat{"size and mtime match<br/>the synced state?"} -- yes --> drop["nothing to upload"]
        stat -- no --> enc["read, encrypt chunks,<br/>upload missing blobs"]
        enc --> commit["commit with parentRev"]
        commit -->|201| done["update files"]
        commit -->|409| merge2["apply or merge the head<br/>(at most 5 rounds)"]
        merge2 --> commit
        commit -->|400, 413, 422| keep["keep queued, go on"]
        commit -->|other error| stop["stop the sync, keep the outbox"]
    end
    subgraph merge["Merge"]
        direction TB
        text{"text file?"} -- yes --> diff3["diff3 with the base revision"]
        diff3 -->|clean, still parses| commitm["commit the result"]
        diff3 -->|conflict| copy["remote wins the path,<br/>local saved as a conflict copy"]
        text -- no --> copy
    end
    merge1 -.-> merge
    merge2 -.-> merge
```

- **Pull:** for each change, decrypt the metadata, check it (crypto.md 8.3), and compare
  with `files`. The local file is always hashed first, so a stat that looks unchanged
  can't let a remote write replace an edit. If the local file is unchanged since the last
  sync, write the remote version. If both sides changed, merge. Equal content is adopted
  without a write. A revision that fails its checks is skipped with a warning. If writing
  a revision fails (a name this file system refuses, or one that differs only in case from
  another file on a case-insensitive file system), it is kept in `meta.failed`, a warning
  is shown once, and the pull goes on; every later pull tries it again.
- **Deletions:** a remote deletion of a file edited here keeps the edit and commits it on
  top of the deletion. A local deletion of a file edited elsewhere loses to the edit.
- **Push:** for each outbox entry, skip a file whose size and mtime match its synced state
  (as the scan does: Obsidian's events queue every file a pull writes, and those need no
  upload), otherwise read the file, encrypt the chunks, upload the missing
  blobs, then commit with `parentRev` from `files`. On `409`, apply or merge the head
  returned in the error, which queues the result for the next push round (at most 5 per
  sync). A `400`, `413` or `422` for one file keeps it queued and the sync goes on. Any
  other error, such as `507 storage_full` or `quota_exceeded` (protocol.md 12), stops the
  sync with the server's message, and the outbox is kept for the next one.
- **Live updates:** `LiveLoop` long-polls `/wait` (protocol.md 10.2). A new `seq` runs a
  sync; a new `locksSeq` refetches the lock list. Local changes sync 2 seconds after the
  last one, and a 2-minute timer is the fallback when a wait is lost. When the app comes
  back to the foreground or the network returns, the loop's backoff ends and a sync runs;
  if connecting failed for want of a network, the plugin connects again then and on the
  timer. Every request gives up after 60 seconds (`NetworkError`), so one that hangs while
  a mobile app is suspended doesn't stall later syncs. A chunk download that can't reach
  the server is tried twice more, after 1 and 4 seconds, before the sync stops. On mobile,
  which has no status bar, a sync that stops for want of the server says so in a notice,
  once until the next good sync. While a sync receives changes, the status shows the path
  of the file it is on.
- **Locks:** `LockManager` holds a soft lock on the mergeable note in the active editor
  and renews it every `ttl / 2`. The `clientId` is 16 random bytes in the app's local
  storage. If another device holds the note, a notice says so once, and a status-bar item
  shows "<device> is editing" while that note is active. Locks never block an edit or a
  commit: a concurrent edit still goes through the 409 merge.
- **Merge:** text files (by extension: md, txt, canvas, base, json, css, js, csv, tsv,
  yaml, yml, html, xml, svg) go through diff3 (`node-diff3`) with the base revision. A
  clean result is committed; JSON and canvas results must still parse. Otherwise the
  remote version wins the path and the local version is saved as
  `name (conflict <device> YYYY-MM-DD HHmm).ext`, with ` 2`, ` 3`... for more copies in
  the same minute. Binary files always get a conflict copy.
- **Files on disk:** notes and attachments go through the Vault API (`ObsidianFs`), so
  Obsidian's index stays current. Obsidian doesn't index hidden folders, so `configDir` is
  listed, read and written through `vault.adapter` (`AdapterFs`). Other hidden files and
  folders, including other config folders, aren't synced.
- **Config files:** a pull holds back the active `configDir/community-plugins.json` and
  writes it after everything else, so plugins are on disk before Obsidian turns them on.
  The held-back revisions are saved in `meta.deferred` before the cursor moves past them.
  After a sync that wrote to the active `configDir`, the plugin asks once per session to
  reload Obsidian (`app:reload`). Any vault member's key can write other plugins' code
  (`plugins/<id>/main.js`), which runs on every device after the reload, so the dialog
  lists each plugin whose code arrived: added or changed, and by which device (the writer
  in the revision's encrypted metadata, named from the keyring). Plugin code not listed
  yet asks again, even after "Later". The dialog also lists the config files the sync
  wrote, and the status window lists every config file other devices wrote or deleted since
  Obsidian started, with the device, how often and when last (in memory only, never logged):
  a file received again and again is one another device keeps rewriting. On a device's first sync of a config file (no synced
  state, both sides have it), the vault's version replaces the local one without a
  conflict copy, so a new device takes the vault's settings instead of pushing its
  defaults as conflicts. After that, config files merge like notes (JSON must still parse).
- **History and restore:** "Show file history" (also "Sync history" in the file menu)
  lists a file's revisions newest first, 50 at a time, from `GET .../revs`. Each row comes
  from the decrypted metadata (size, deletion, the writing device, named from the
  keyring); revisions that fail their checks are left out and counted. Text files can be
  previewed. Restoring syncs first, so unsynced local edits become a revision of their
  own, then writes the old content to the file and commits it as a new revision on top of
  the head, so a restore never rewrites history. The server prunes old revisions
  (protocol.md 9.3), and the dialog says what it keeps. "Restore a deleted file" lists the synced paths
  whose last revision is a deletion and opens the same history.

- **Pairing:** a new key of an existing vault is pending; it shows its pairing code and
  polls every 5 seconds. On an active device, "Approve devices" lists the vault's pending
  keys with codes computed locally from their public keys. Approving adds the key to the
  keyring, uploads the next version (retrying on `409 keyring_version`), then approves the
  key on the server.

```mermaid
sequenceDiagram
    participant N as New device (pending)
    participant S as Server
    participant A as Active device
    N->>S: login with a new key (pending)
    Note over N: shows its pairing code
    loop every 5 s until active
        N->>S: POST /vaults/open
        S-->>N: membership pending
    end
    A->>S: list the vault's pending keys
    Note over A: computes each code from the public key
    Note over N,A: the user compares the codes
    A->>S: GET keyring, add the key, PUT next version (retry on 409)
    A->>S: approve the key
    N->>S: POST /vaults/open
    S-->>N: membership active
    N->>S: GET keyring, verify, sync
```
- **Recovery key:** offered once after this device creates a vault, and in the settings
  (create, replace, remove). A new key is shown once and set only after the user confirms
  they stored it. The pairing dialog has "Use a recovery key": the device opens the
  current keyring with it, adds itself, and uploads the next version signed by the
  recovery key; the server activates the key and connect goes on at the next poll
  (crypto.md 9).
- **Removing a key:** the settings list every key of the keyring (fingerprint, device
  name, date added, with status and last seen from the server), this device's marked.
  "Remove" (on any key but this device's) revokes the key on the server, then uploads
  the next keyring without it under a new epoch. If the removed device set the recovery
  key, that goes too and the user is asked to create a new one. On connect, a removal this
  device started but didn't finish is finished. Keyring keys that another device removed
  on the server, or that the server reports removed, are shown in a dialog: Remove
  (revokes and rotates as above) or Keep, which is remembered for that key (crypto.md 8.4).
- **Re-encryption:** each sync ends by committing again, under the current epoch, the
  unchanged live files whose last synced revision used an older one (`SyncedFile.epoch`).
  The engine fetches the keyring when the change feed reports a newer version, or once
  when a revision uses an unknown epoch.
- **Keyring pinning:** on connect, the pinned version is fetched again and compared with
  the pin, then every later version is checked in order (crypto.md 6.4).
- **First sync:** when a device connects to a vault it has never synced (no cursor in its
  local state), a dialog shows the server, the vault, the device name and key fingerprint,
  the number of local files, whether the server vault is empty and what the sync does.
  The sync starts only when the user confirms; "Not now" disconnects, and the next connect
  asks again. The sync then runs in the background, with a notice showing its progress.
- **Remote-only devices:** on connect, the keyring's policy for this device decides
  whether it is remote-only. A remote-only device keeps its notes and attachments on disk
  as zero-byte stubs, with the content sealed under a local key, and can't manage the
  vault (approve, remove, recovery). Its sessions last 5 minutes, and each login renews
  its lease; when the grace period passes without a renewal, the files lock. Details are
  in [remote-only.md](remote-only.md).

### 4.3 Change detection
- The Vault API's `create`, `modify`, `delete` and `rename` events cover notes and
  attachments. The undocumented `vault.on('raw')` event covers the hidden config folders;
  only its hidden paths are used.
- A scan on every sync (and so on startup) compares `mtime`/`size` with `files` and
  hashes candidates, as a fallback. On a remote-only device the scan sees each file's
  real size and times, not the stub's.
- Excluded paths (section 4.4) are filtered before anything is queued.
  A scan doesn't descend into excluded folders such as `node_modules`.
- **Exclude lists:** two lists in the settings, one pattern per line. "Excluded paths" is
  kept per device in the plugin's `data.json` (which is itself never synced). "Excluded
  paths on all devices" is the file `syncryption-excludes.txt` at the top of the config
  folder, which syncs like any other config file (encrypted, with history and merges), so
  it applies on every device; it can also be edited by hand. A path is excluded if either
  list matches it, and no pattern excludes that file itself. A pattern is vault-relative
  and matches the path or anything inside it; `*` and `?` match within a path segment and
  `**` across segments. Lines starting with `#` are comments. Excluding a synced path
  stops syncing it without deleting it anywhere.
- A device's first sync fetches the vault's list before the change feed, so it downloads
  nothing the list excludes. Later changes to the list apply from the next revision the
  device receives.

### 4.4 Sync scope
- The whole vault is synced in place, including `app.vault.configDir`. It is not a nested
  vault.
- Notes and attachments go through the Vault API, so Obsidian's index stays current. The
  hidden `configDir` goes through `app.vault.adapter`. Both work on desktop and on
  mobile.
- Only the active `app.vault.configDir` is synced. A device that sets another config
  folder through Obsidian's "Override config folder" setting syncs only that folder, so
  its settings stay apart from those of devices using a different one.
- Never synced (`sync/filter.ts`):
  - the plugin's own folder, `plugins/vault-syncryption` in the config folder
  - `workspace.json`, `workspace-mobile.json` and `workspaces.json` at the top of a config
    folder
  - `.trash`, `.git` and `node_modules` folders, and `.DS_Store`, `Thumbs.db` and
    `desktop.ini` files, at any depth
  - hidden files and folders outside `configDir`, including other config folders (Obsidian
    doesn't index them)
  - the paths matched by the device's or the vault's exclude list (section 4.3). A device
    that overrides its config folder uses the vault's list in that folder
  - paths that `normPath` rejects ([crypto.md](crypto.md) section 5.2), such as a name
    with `\` on Linux or macOS. Every write and deletion checks the path again.
- `community-plugins.json` is written last, and the user is asked to reload Obsidian. On a
  device's first sync, the vault's config files replace the local defaults without
  conflict copies (section 4.2, Config files).

### 4.5 Mobile
The plugin uses no Node APIs outside desktop-only code: WebCrypto, `@noble/*`,
`requestUrl` and long-poll. On phones:
- **Large files:** downloads are checked and decrypted one 4 MiB chunk at a time, on the
  main thread. On a remote-only device each chunk goes straight into the local store, so
  memory doesn't grow with the file (remote-only.md 7). A full device collects the chunks
  into one buffer of the file's size, so a download needs about 1x the file. Uploads read,
  hash and encrypt a file whole, about 2x its size, and so does opening a file in
  Obsidian, so files of several hundred MB may still get the app killed on a phone.
- **Storage:** a remote-only device asks the browser to keep its storage
  (`navigator.storage.persist()`), as the local store is its only copy. When IndexedDB is
  full, the sync stops with one notice that says so, with the usage and quota the browser
  reports, instead of failing file by file.
- **Unicode normalization:** `fileId` uses the NFC form of a path, but files are written
  under the name as sent. A file named in NFD on one device and NFC on another (rare:
  macOS keeps both) can show up twice on Android.
- **Device names:** a phone has no hostname, so its default device name is "iPhone",
  "iPad", "Android phone" or "Android tablet" (desktops use the hostname). Several phones
  of the same kind look alike in approvals, conflict copies and "is editing" notices until
  they are renamed in the settings.
- **Scans:** every sync scans the vault and the config folders (one `stat` per config
  file), which costs battery on large vaults.
- **Passphrases:** a stored encryption key that has a passphrase asks for it on every cold
  start, and iOS restarts apps often. Keys the plugin generates have no passphrase.

## 5. Repository and CI
- `testvectors/` is read by both the pytest and the vitest suites.
- CI runs on every PR and on pushes to `main`, in three check jobs, and two more on
  pushes to `main` once all three pass:
  - `backend`: `uv sync --locked`, `ruff check`, `ruff format --check`, `pytest`.
  - `container`: `backend/container-checks.sh` (section 3).
  - `plugin`: checks that the root `manifest.json` and `versions.json` match the plugin's,
    then `eslint`, `npm run api-types -- --check`, `vitest` and the build. The tests run
    against the real backend (started with uv) and against `ssh-keygen` and the Go `age`
    CLI for interop, and fail rather than skip if either is missing (`REQUIRE_BACKEND=1`,
    `REQUIRE_AGE=1`).
  - `image`: if `backend/pyproject.toml` has a server version with no
    `backend-v<x.y.z>` release yet, builds the server image, pushes it tagged `<x.y.z>` and
    `latest`, and creates that release.
  - `release`: if `manifest.json` has a plugin version with no release yet, builds the
    plugin and creates the release (tag = version) with `main.js`, `manifest.json` and
    `styles.css`.
- On GitHub, `.github/workflows/release.yml` publishes each new plugin version as a
  release with `main.js`, `manifest.json` and `styles.css`, each with a build provenance
  attestation. `.github/workflows/backend-image.yml` builds each new server version for
  amd64 and arm64, pushes it to `ghcr.io/ibehren1/vault-syncryption` tagged `<x.y.z>` and
  `latest`, attests it, and publishes a `backend-v<x.y.z>` release, which is never marked
  Latest (Latest stays the plugin's, which Obsidian and BRAT read).
