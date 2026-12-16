# Enrollment: what is consumed, when (Phase 2B-B)

Describes the behaviour of `PairingEngine` as implemented and tested. Scope: create, activate, confirm.
No HTTP routes, session grants or revocation exist yet; those are later batches.

## Units
- **Challenge**: one-time, 60 s, bound to a purpose (and to a pairing for every purpose except
  `PAIRING_CREATE`/`SESSION`). Only `SHA-256(nonce)` is stored; the client sends the nonce back.
- **Enrollment code**: 128-bit random, only `SHA-256(code)` is stored, valid for 10 minutes, one live code per pairing.
- Every request runs in **one database transaction**. Row locks are taken in a fixed order:
  challenge, then pairing, then the live code.

## Outcome table
| Situation | Nonce | Code | Other writes | Result |
|---|---|---|---|---|
| Challenge unknown, expired, already used, wrong purpose/pairing, or wrong nonce | not changed | not changed | none | `CHALLENGE_INVALID` |
| Challenge valid, request later rejected for any reason below | **consumed, committed** | see rows | see rows | rejection |
| Wrong code (no live code matches) | consumed | untouched (no counter, no invalidation) | in-memory throttle counters only | `CODE_INVALID`; `Throttled` after the limit, without reading or writing rows |
| Correct code, invalid PoP | consumed | `failed_attempts + 1`; **invalidated** at `max_attempts` (5) | audit event | `PROOF_INVALID` |
| Pairing past its deadline | consumed | live code invalidated | pairing → `EXPIRED`, keys → `REVOKED` (same transaction) | `EXPIRED` |
| Code expired but pairing still valid | consumed | untouched | none | `CODE_INVALID` |
| Pairing not in the required state (e.g. code already used, pairing revoked) | consumed | untouched | none | `CONFLICT` |
| Key already registered anywhere (fingerprint or raw key) | consumed | **not consumed** (savepoint rolled back) | none | `KEY_UNAVAILABLE` / `CONFLICT` |
| Success | consumed | consumed (`consumed_by_device_id`) | member, key, state change, audit | `Success` |
| Unexpected exception anywhere | **not consumed** (full rollback) | **not consumed** | none | exception; the same request may be retried |

A failed attempt therefore never "un-spends" a nonce, and a rolled-back transaction never half-spends one.

## Create idempotency
An equivalent create (same `pairingId`, admin device, key fingerprint and code hash) against a still-`PENDING`,
unexpired pairing returns `Replayed` with no new rows, including when equivalent requests run concurrently:
the loser of the primary-key race rolls back to its savepoint, re-reads the winner under lock and compares.
Any difference, or any other state, is `CONFLICT`. A client that gets `CONFLICT` must use a new `pairingId` and a new key.

## Keys
`PublicKeyMaterial` can only be built from a serialized Tink public keyset containing exactly one ENABLED
Ed25519 key with output prefix `TINK`. The raw key and Tink key id are read from that keyset, so the stored keyset
and raw key cannot disagree. Fingerprints and raw keys are unique over all history, so a revoked key never re-enrols.

## Signatures
Proofs are verified with the raw key. Accepted forms: the 64-byte Ed25519 signature, or the Tink `TINK` form
`0x01 || uint32 tinkKeyId || 64 bytes` whose key id must equal the registered one. Verified against Tink 1.18.0
(`TinkCompatibilityTest`, test-only dependency).

## Known limits
- Throttle counters are in memory (single relay instance).
- Compatibility with the Android app's own keysets and signatures is not yet shown end to end; only Tink itself is.
