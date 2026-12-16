# Android Relay Contract — Protocol v3

**Status:** frozen compatibility baseline for the existing Android client  
**Android source of truth:** `midohub129/NEXLINK`, branch `main`, commit `2fb0d01f294c18fd8c8a5e4b80fb34ff70f3fcb8`  
**Scope:** describe and test the existing envelope/signature/transport boundary. This document does not claim that durable relay ACKs or application ACKs are implemented by Android.

## 1. Compatibility rule

The relay MUST accept and emit the existing Android Protocol v3 envelope without changing its signed fields or cryptographic byte encodings. Server-only routing, queue, delivery and audit state MUST remain outside the signed envelope unless a future, explicitly versioned Android protocol adds those fields.

The Android client currently expects a JSON object representing a `RelayEnvelope` on every inbound WebSocket text frame. It does not currently decode typed frames such as `DELIVER_ENVELOPE`, `RELAY_ACCEPTED`, `RELAY_REJECTED`, `APP_ACK` or `ACK_CONFIRMED`.

## 2. Envelope JSON

The current wire object contains these required semantic fields. The current Android parser does not reject additional unknown keys (see below).

| Field | JSON type | Constraint / meaning |
|---|---|---|
| `protocolVersion` | integer | Must equal `3` |
| `messageId` | string | Non-blank; stable message identity and client replay key |
| `pairingId` | string | Non-blank pairing identifier |
| `keyEpoch` | integer | Positive; recipient encryption-key generation |
| `senderDeviceId` | string | Non-blank claimed sender; server MUST compare with authenticated session |
| `recipientDeviceId` | string | Non-blank claimed recipient; server MUST resolve/compare against pairing membership |
| `messageType` | string | Non-blank application message type |
| `sentAt` | integer | Positive signed 64-bit Unix epoch milliseconds |
| `ciphertext` | string | Non-blank Base64 (Android Base64.NO_WRAP) of Tink HPKE ciphertext |
| `signature` | string | Non-blank Base64 (Android Base64.NO_WRAP) of Tink Ed25519 signature |

Example shape (illustrative values; not a valid authenticated message):

```json
{
  "protocolVersion": 3,
  "messageId": "message-001",
  "pairingId": "pairing-001",
  "keyEpoch": 7,
  "senderDeviceId": "device-a",
  "recipientDeviceId": "device-b",
  "messageType": "TEXT",
  "sentAt": 1700000000000,
  "ciphertext": "BASE64_TINK_HPKE_CIPHERTEXT",
  "signature": "BASE64_TINK_ED25519_SIGNATURE"
}
```

Android uses `JSONObject` to encode/decode this object. The receiver requires all fields above and rejects a different protocol version. The current parser does not enforce rejection of unknown additional JSON keys; the relay MUST NOT rely on adding extra keys as a way to negotiate required semantics.

The JSON types above describe what Android emits, not what its parser enforces. In Android's platform `org.json` (AOSP libcore, as checked against API 19 and main), `getInt`/`getLong` also accept numeric strings and truncate fractional values. Out-of-range handling differs by input: `getInt` narrows a non-`Integer` numeric value with `intValue()`, so a `Long` wraps, while a numeric string is parsed as a double, so an out-of-range value saturates; `getLong` on a numeric string loses precision beyond 2^53. `getString` also converts non-string values to text. The relay MUST parse these fields strictly and MUST NOT rely on equivalent leniency.

## 3. Signature contract (must be byte-for-byte compatible)

Android signs the result of `RelayEnvelope.signingBytes()`, not the JSON serialization. The signature primitive is the Tink `ED25519` public-key-signature primitive. The public signing key is exported as a Tink public keyset; its Android representation is Base64 without line wrapping.

All integer fields are big-endian. Every string is encoded as UTF-8 and preceded by a signed 32-bit big-endian byte length (not character count). The exact sequence is:

1. length-prefixed UTF-8 string `NEXLINK-RELAY-ENVELOPE`
2. 32-bit integer `3` (protocol version)
3. length-prefixed `messageId`
4. length-prefixed `pairingId`
5. 32-bit integer `keyEpoch`
6. length-prefixed `senderDeviceId`
7. length-prefixed `recipientDeviceId`
8. length-prefixed `messageType`
9. 64-bit integer `sentAt`
10. length-prefixed `ciphertext` **as its Base64 text**, not decoded ciphertext bytes

The `signature` field is not included in the signed bytes. The JSON property order and whitespace are not cryptographic inputs.

The relay MUST verify the signature against the sender's authenticated public signing key associated with this pairing. It MUST NOT trust a client-provided public key or a sender ID merely because it appears in the envelope. A valid signature proves possession of the paired signing key; it does not replace session authentication or active-pairing checks.

### Fixed signature-byte test vector

Inputs:

- messageId: `message-001`
- pairingId: `pairing-001`
- keyEpoch: `7`
- senderDeviceId: `device-a`
- recipientDeviceId: `device-b`
- messageType: `TEXT`
- sentAt: `1700000000000`
- ciphertext: `Y2lwaGVydGV4`

Expected `signingBytes()` length: **120 bytes**.

Expected lowercase hexadecimal bytes:

```text
000000164e45584c494e4b2d52454c41592d454e56454c4f5045000000030000000b6d6573736167652d3030310000000b70616972696e672d30303100000007000000086465766963652d61000000086465766963652d6200000004544558540000018bcfe568000000000c59326c776147567964475634
```

The relay repository's `AndroidV3EnvelopeSigningTest` pins this vector to prevent accidental changes in field order, integer endianness, string encoding or length calculation.

## 4. Encryption-context contract (relay treats ciphertext as opaque)

Android uses Google Tink HPKE with template:

`DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_AES_256_GCM`

The HPKE `contextInfo` bytes are independently encoded as:

1. 32-bit integer `3` (context format version)
2. 32-bit integer `3` (Relay protocol version)
3. length-prefixed UTF-8 `messageId`
4. length-prefixed UTF-8 `pairingId`
5. 32-bit integer `keyEpoch`
6. length-prefixed UTF-8 `senderDeviceId`
7. length-prefixed UTF-8 `recipientDeviceId`
8. length-prefixed UTF-8 `messageType`
9. 64-bit integer `sentAt`

The relay MUST NOT decrypt or rewrite ciphertext. Since the context is authenticated by HPKE, changing any of these values causes recipient decryption to fail. The relay can verify the sender signature over the envelope fields, but cannot independently verify HPKE context correctness without decrypting (which it must not do).

## 5. Key epochs and pairing epochs are different

- `keyEpoch` in Android v3 identifies the **recipient encryption-key generation** used for this ciphertext. It is cryptographically bound into both the HPKE context and sender signature.
- A **pairing epoch** is relay-side lifecycle/version state for an active pairing and revocation/key-state transitions. It is not present in the Android v3 envelope.

The relay MUST NOT rename or reinterpret `keyEpoch` as `pairingEpoch`. Pairing state and its current lifecycle epoch are checked from server-side records. The server's allowed recipient key epochs must follow the pairing/key-rotation policy; do not assume every old key epoch is valid indefinitely.

## 6. Existing WebSocket transport contract

Android `NetworkClient` currently:

- accepts only a `wss://` URL with a host and without URL user-info or fragment;
- obtains an opaque short-lived token through `AuthManager.TokenProvider`;
- sends `Authorization: Bearer <token>`;
- sends `X-NEXLINK-Device-Id: <local device id>`;
- sends `RelayEnvelope.toJson()` as a WebSocket text frame;
- returns the result of OkHttp `WebSocket.send()` from `send()`;
- parses every inbound text frame directly as a v3 `RelayEnvelope` and checks that its recipient equals the local device.

The relay MUST derive sender identity from the authenticated session. The device-ID header is a consistency hint, not authentication. A mismatch between the authenticated device and header/envelope sender MUST be rejected.

**Important:** `send() == true` means only that OkHttp accepted the frame for local transmission. It is not proof of server receipt, PostgreSQL commit, queueing or recipient delivery.

The current `AuthManager` does not define the device enrollment challenge, proof-of-possession request, token endpoint, token response JSON or refresh HTTP contract. Those remain to be designed before implementing device registration or token issuance. Do not invent them from the client abstraction.

## 7. Current limitations and required future protocol extension

The existing Android v3 client has no typed transport-frame dispatcher and no application ACK callback/API. Consequently:

- A server frame such as `{"type":"RELAY_ACCEPTED"}` is currently parsed as an envelope and rejected.
- A wrapper such as `{"type":"DELIVER_ENVELOPE","envelope":{...}}` is also not supported.
- Android does not consume a server sequence number.
- Android does not send `APP_ACK` after durable Room Inbox storage through `NetworkClient`.

Until a separately approved Android transport change is made, the compatibility path can deliver only the bare v3 envelope JSON as inbound text. It cannot expose a truthful `RELAY_ACCEPTED` or `APP_ACK` exchange to Android. Do not claim end-to-end application acknowledgement or client-observed ordered delivery in this compatibility phase.

A future protocol version must define typed frames and explicit DTOs for at least authentication outcome, envelope submission outcome, delivery, and application ACK. That extension must be versioned and tested separately; do not silently change v3.

## 8. Replay and offline-queue compatibility

Android's default `ReplayGuard` rejects messages older than **10 minutes** (`DEFAULT_MAX_AGE_MILLIS`) and messages more than **2 minutes** in the future (`DEFAULT_MAX_FUTURE_SKEW_MILLIS`). Its durable replay key is `(pairingId, messageId)`.

Therefore a relay queue that delivers a message more than 10 minutes after its `sentAt` will be rejected by the current Android receiver, even if the server retained it. This is a known compatibility constraint, not a server retention policy. Before enabling longer offline delivery, the product must choose whether to change Android's freshness policy in a future approved change, expire queued messages within the current acceptance window, or introduce an explicit, authenticated delivery-time/freshness design. Do not silently rewrite `sentAt`; it is signed and HPKE-bound.

The current Android client does not persist sealed envelopes, so it cannot resend an identical envelope after a crash or restart; `SecureEnvelopeCodec.seal()` generates a new `messageId`, `sentAt` and ciphertext on every call, so a re-sealed message is a new message and may produce a duplicate notification. Resending the identical envelope can only succeed at the receiver while it is within the `ReplayGuard` window of its original `sentAt`. An outbox is outside this document's scope.

Server idempotency MUST be scoped by `(pairingId, authenticatedSender, messageId)`, where `authenticatedSender` is derived from the authenticated session. Android's local replay store uses `(pairingId, messageId)`. Retries may redeliver the same envelope; recipient-side duplicate rejection is expected.

## 9. Server enforcement requirements

For each submitted v3 envelope, the relay must:

1. Authenticate the WSS session and derive the sender device ID from it.
2. Verify header and envelope sender claims match the authenticated device.
3. Load the pairing and require it to be active; confirm the authenticated sender is one of its participants.
4. Resolve the other participant as the recipient; compare it with the envelope recipient claim.
5. Validate protocol version, positive key epoch, bounded identifiers, timestamp policy, Base64 encoding and configured ciphertext/signature size limits.
6. Resolve the sender's authenticated public signing key for this pairing and verify the exact v3 signing bytes.
7. Apply the pairing's recipient-key-epoch acceptance policy.
8. Persist the opaque original envelope and delivery/idempotency state atomically.
9. Emit a durable-acceptance result only after commit — noting that current Android cannot consume that result.

The relay must not trust a client-supplied recipient as routing authority, must not decrypt payloads, and must not log tokens, signatures or ciphertext.

## 10. Source references

- Android `RelayEnvelope.kt`: v3 fields, JSON mapping and signature-byte encoder.
- Android `EncryptionLayer.kt`: HPKE template and context encoding.
- Android `SecureEnvelopeCodec.kt`: envelope construction, Ed25519 signing, peer-key verification and pairing authorization.
- Android `NetworkClient.kt`: WSS headers, raw envelope frames and local-send Boolean semantics.
- Android `AuthManager.kt`: in-memory short-lived token abstraction.
- Android `ReplayGuard.kt`: 10-minute age limit, 2-minute future skew and local replay key.
- Android `KeyManagement.kt`: Tink ED25519 key template and exported public Tink keyset representation.
