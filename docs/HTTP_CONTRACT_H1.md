# HTTP contract, phase H1

Source of truth: `R-HTTP_DESIGN_SPEC.md` v2.4 (approved). This file records what H1 implements.

**H1 is a foundation for the HTTP contract, not a production-complete pairing cycle.** Without H2 (`status`) a client
cannot recover from a lost `activate`/`confirm` response and the admin cannot learn the linked key through the relay.

| Route | Proof | Success |
|---|---|---|
| `POST /v1/auth/challenges` | none (rate limited) | `200` `{challengeId, nonce, expiresAtMillis}` |
| `POST /v1/pairings` | admin PoP (`PAIRING_CREATE`) | `201` `{status:"PENDING", expiresAtMillis}`; an equivalent repeat gives the same answer |
| `POST /v1/pairings/{id}/activate` | code + linked PoP (`PAIRING_ACTIVATE`) | `200` `{status:"AWAITING_CONFIRMATION", expiresAtMillis}` |
| `POST /v1/pairings/{id}/confirm` | admin PoP (`PAIRING_CONFIRM`) | `200` `{status:"ACTIVE"}` |
| `POST /v1/pairings/{id}/status` (H2) | PoP of a member (`PAIRING_STATUS`) | `200`, see below |
| `POST /v1/pairings/{id}/revoke` (H3) | PoP of a member (`PAIRING_REVOKE`) | `200` `{status:"REVOKED"}` |

Rules
- JSON only (`415` otherwise). Body at most 8 KiB, enforced while reading, also when there is no `Content-Length` (`400`). Unknown, missing or wrongly typed fields, and **duplicate keys** (compared after unescaping, at any depth): `400`.
- A malformed request (400/415) is answered from the request alone, before any database access, schema check or limit, so it does not depend on server state. A well-formed request while the schema is unhealthy gets `503`.
- Binary values: standard Base64 with padding, strict. `nonce` and `codeHash`, `linkedKeyFingerprint` are 32 bytes;
  `pop` is 64 or 69 bytes; `code` is 16 to 128 bytes; keysets are the Android `encodedKeyset` as is.
- `expiresAtMillis` is an integer (milliseconds); the challenge value is the one signed inside the PoP preimage.
- The role is derived from the route. `source` for throttling is never sent by the client.
- Every rejection that reaches the engine is one `401` with `{"error":"REQUEST_REJECTED"}`; malformed requests are `400`;
  limits are `429` + `Retry-After`; unexpected failures are `503`/`500` with `{"error":"UNAVAILABLE"}` and nothing consumed.
- Nothing secret is logged (code, nonce, keyset, proof).

Challenge purposes accepted: `PAIRING_CREATE` (no `pairingId`), `PAIRING_ACTIVATE`, `PAIRING_CONFIRM`, `PAIRING_STATUS` (H2), `PAIRING_REVOKE` (H3) (with `pairingId`).
A challenge for an unknown pairing returns a response of the same shape as a real one.

Examples: `app/src/test/resources/http/h1-contract-examples.json`, SHA-256
`2ec71fdee9aae0b2e46bb304da1145ede56b092422a622d9475ecdcabe565374` (checked by `ContractExamplesTest`).

## H2: `POST /v1/pairings/{id}/status`

Request: `{"deviceId", "challengeId", "nonce", "pop"}` (all required, unknown fields refused). The PoP is for purpose
`PAIRING_STATUS` with an empty `extra`, signed by the key the relay holds for that `deviceId` in that pairing. The client
never sends a key or a role: both are read from the pairing's membership in the database.

Response `200` (always with `Cache-Control: no-store`):

| Pairing state | Admin | Linked |
|---|---|---|
| `PENDING` | `status`, `expiresAtMillis` | not a member yet (`401`) |
| `AWAITING_CONFIRMATION` | `status`, `expiresAtMillis`, `linkedDeviceId`, `linkedSigningKeyset` | `status`, `expiresAtMillis` |
| `ACTIVE`, `SUSPENDED` | `status` | `status` |
| `EXPIRED`, `REVOKED` | `status` | `status` |

- The linked key is returned to the admin only while the pairing awaits confirmation; the admin computes the fingerprint
  itself and confirms with it. The linked side never receives any key. Fields that do not apply are omitted.
- A member whose key was revoked (expired or revoked pairing) can read the final state, nothing else; every other
  operation is refused. In any other state the member's key must be active.
- Any failure to prove membership (not a member, unknown pairing, wrong purpose, challenge used, expired or for another
  pairing, bad signature) is the same `401`. Malformed requests are `400`/`415`.
- Each query consumes one challenge, so it counts in L2, L3 and L4 (not L1). The client interval is a recommendation, not
  enforced: at least 10 s (admin), 30 s (linked) when both devices share one source. See `OPERATIONS.md`.
- Recovery after a lost response: ask for the state, never repeat `activate`/`confirm` (a repeat is refused and changes
  nothing). A lost `create` response is recovered by repeating the equivalent `create`, then `status`.
- Not audited; no schema change. Android signing of `PAIRING_STATUS` is not yet proven against a real Android signature.

## H3: `POST /v1/pairings/{id}/revoke`

Request: the same shape as `status`: `{"deviceId", "challengeId", "nonce", "pop"}`; no reason is accepted. The PoP is for
purpose `PAIRING_REVOKE` with an empty `extra`; the key and the role are read from the pairing's membership.

- Either member may revoke while the pairing is `PENDING`, `AWAITING_CONFIRMATION`, `ACTIVE` or `SUSPENDED`, with its active key.
  `200` `{"status":"REVOKED"}`. A compromised device can therefore also end a legitimate pairing: accepted, revocation is the safety valve.
- One transaction: pairing to `REVOKED` (`revoked_by_role` set), all active keys to `REVOKED`, the live enrollment code invalidated,
  the pairing's `session_pairings` grants deleted (the device sessions themselves are untouched), one `PAIRING_REVOKED` audit event.
- A repeat on an already revoked pairing by a member (even with the now revoked key) is `200` again, without a second audit event.
  An `EXPIRED` pairing cannot be revoked (`401`). Any failure to prove membership is the usual uniform `401`.
- Afterwards activate, confirm and create fail (`401`), a challenge issued before the revocation is refused when used after it, and the
  revoked keys can never be registered or used again; members can still read `REVOKED` through `status`.
- Revoke challenges have their own limit L6 (20 per source per 10 minutes), outside L2, L3 and L4, so polling by other devices behind the
  same source cannot starve a revocation.
- Android signing of `PAIRING_REVOKE` is not yet proven against a real Android signature (the relay-side vector exists).

## H4: sessions

### `POST /v1/auth/challenges` with `{"purpose":"SESSION"}`
No `pairingId` (a body with one is `400`). Counted only in L7: 120 per source per 10 minutes, then `429` with `Retry-After`.

### `POST /v1/sessions`
Request: `{"deviceId","challengeId","nonce","proofs":[{"pairingId","pop"}]}`; `nonce` Base64 of 32 bytes, `pop` Base64 of a 64-byte or 69-byte
(Tink) Ed25519 signature; 1 to 8 proofs, distinct pairing ids; unknown fields refused. Each proof is for purpose `SESSION` over
`Pop.preimage(SESSION, serverId, pairingId, deviceId, role, nonce, challengeExpiryMillis, fingerprint, extra = empty)`; the role and the key are read from the membership
in the database and the nonce is shared by all proofs.

- `201` `{"token","tokenType":"Bearer","expiresAtMillis","grants":[pairingId...]}` with `Cache-Control: no-store`. `expiresAtMillis` is the database expiry (15 minutes).
- Every refusal is the uniform `401 {"error":"REQUEST_REJECTED"}`: unknown/used/expired/wrong challenge or nonce, a pairing that is not `ACTIVE`,
  a non-member, a wrong role, key, purpose, pairing or origin, a bad proof. All-or-nothing: one bad proof of several means no session and no grant.
- A refused request still consumes its challenge (a wrong nonce or an invalid challenge consumes nothing). Shape errors are `400`/`415`, before any database access.
- `503 {"error":"UNAVAILABLE"}` also covers an unknown COMMIT outcome of the challenge: ask for a new challenge. See `OPERATIONS.md`.

### `GET /v1/pairings/{id}/access`
Headers: `Authorization: Bearer <token>` and `X-NEXLINK-Device-Id: <deviceId>`. `200` `{"role":"ADMIN"|"LINKED"}` (`Cache-Control: no-store`) when the
session is valid for that device and holds a grant for the pairing while it is `ACTIVE` with an `ACTIVE` key; otherwise the uniform `401`
(missing/malformed header, unknown or expired or revoked session, other device, no grant, revoked or suspended pairing). An invalid pairing id in the path is `400`.
Android signing of `SESSION` is not yet proven against a real Android signature (the relay-side vector exists).
