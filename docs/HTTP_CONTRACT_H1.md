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

Challenge purposes accepted in H1: `PAIRING_CREATE` (no `pairingId`), `PAIRING_ACTIVATE`, `PAIRING_CONFIRM` (with `pairingId`).
A challenge for an unknown pairing returns a response of the same shape as a real one.

Examples: `app/src/test/resources/http/h1-contract-examples.json`, SHA-256
`2ec71fdee9aae0b2e46bb304da1145ede56b092422a622d9475ecdcabe565374` (checked by `ContractExamplesTest`).
