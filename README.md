# Incognito Messaging

End-to-end encrypted messaging service loosely inspired by [Signal](https://signal.org/docs), keeping message ordering on the server via [NATS JetStream](https://nats.io) and storing local state in an encrypted [SQLite](https://www.sqlite.org/) database.

## Architecture & Security

* **Transport & Ordering (`server/`):**
  * Stateless request authentication via `Authorization: base64(ed25519_public_key || timestamp(8B) || ed25519_signature(64B))` signing `method || "\n" || path || "\n" || timestamp || body` (enforced within a ±5s window).
  * NATS JetStream (`LimitsPolicy`) with optimistic concurrency (`WithExpectLastSequence`) to keep message ordering consistent across participants.
* **Messaging (`client/`):**
  * Per-chat Ed25519 identity keys and per-message X25519 key rotation.
  * Message keys are derived from `X25519` shared secrets using `HKDF-SHA256` bound to `(sender_pk, recipient_pk)`, encrypted with `XChaCha20-Poly1305` (authenticated with `sender_pk || recipient_pk` as AAD), and signed with `Ed25519`.
* **Local Storage (`client/database/`):**
  * Password-derived encryption key via `Argon2id`.
  * All sensitive columns in `chats`, `participants`, and `messages` are encrypted with `XChaCha20-Poly1305` and bound to their table, column, and primary key (`chat_id` / `sequence_number`) as AAD.

## Prerequisites

* Go `1.27+` (uses standard-library `crypto/hkdf`, `crypto/mlkem`, and `crypto/mldsa`)
* NATS Server with JetStream enabled
* `sqlc` (only if modifying SQL queries in `client/database/queries.sql`)

## Running

### 1. Start NATS JetStream

```sh
docker run -p 4222:4222 -it nats -js
```

### 2. Start the Server

```sh
go run ./server
```

Optional environment variables:
* `PORT` (default `3000`)
* `NATS_URL` (default `nats://127.0.0.1:4222`)

### 3. Run the Client

```sh
go run ./client -db database.db
```

Optional flags & environment variables:
* `-db`: Path to the local SQLite database file (default `database.db`)
* `SERVER_URL`: Server base URL (default `http://localhost:3000`)

## SQL Code Generation

```sh
sqlc generate -f client/database/sqlc.yaml
```

## Future Research

* Post-quantum & hybrid cryptography (`ML-KEM-768`, `ML-DSA-65`, `X25519 + ML-KEM-768`, `Ed25519 + ML-DSA-65`)
* RFC 9420 (MLS): <https://datatracker.ietf.org/doc/rfc9420/>
