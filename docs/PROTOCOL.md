# Relay Protocol — Draft v1 (Android v3 compatibility clarified)

This document describes the relay-side frame roadmap. The exact existing Android envelope contract is frozen separately in [ANDROID_CONTRACT.md](ANDROID_CONTRACT.md).

## Existing Android compatibility baseline

The current Android client sends and receives a **bare Protocol v3 RelayEnvelope JSON object** over WSS. It does not currently understand typed transport wrappers or ACK frames. The required fields, signature byte encoding, HPKE context encoding, token headers and compatibility limitations are specified in [ANDROID_CONTRACT.md](ANDROID_CONTRACT.md).

Do not implement the frame names below as if the current Android client already supports them.

## Planned typed transport frames (future Android protocol extension)

| Message | Direction | Meaning |
|---|---|---|
| AUTH | Client -> Relay | Authenticate device session |
| AUTH_OK | Relay -> Client | Session accepted |
| AUTH_FAILED | Relay -> Client | Authentication rejected |
| SEND_ENVELOPE | Sender -> Relay | Submit encrypted envelope |
| RELAY_ACCEPTED | Relay -> Sender | Envelope durably committed |
| RELAY_REJECTED | Relay -> Sender | Policy or validation rejection |
| DELIVER_ENVELOPE | Relay -> Recipient | Deliver stored envelope |
| APP_ACK | Recipient -> Relay | App has durably stored envelope |
| ACK_CONFIRMED | Relay -> Recipient | ACK persisted |
| ERROR | Either | Structured protocol error |

These frame names are a roadmap, not a wire-compatible feature of Android v3.

## Semantics to preserve

- `RELAY_ACCEPTED` is emitted only after the database transaction commits.
- `APP_ACK` is separate and must follow durable local Inbox storage.
- Retries are expected; deduplication is mandatory.
- Delivery is at-least-once, not exactly-once.
- Ordering is scoped per pairing (shared across both devices in the pairing) and allocated transactionally by the relay as a single monotonic sequence. The relay is the sole authority that assigns `seq`; clients MUST NOT propose or allocate sequence numbers. The sequence is server-side metadata and is not part of the Android v3 RelayEnvelope JSON, signing bytes, or HPKE context. Android v3 does not currently expose a sequence number to the application.

Message identity and ordering are separate:
- `messageId` is the stable message identity supplied in the Android v3 envelope and is used for idempotency.
- Server idempotency MUST be scoped by `(pairingId, authenticatedSender, messageId)`; sender identity is derived from the authenticated session, not trusted from the envelope.
- The relay assigns `seq` only when accepting a new message.
- A retry of the same message with the same idempotency key `(pairingId, authenticatedSender, messageId)` and identical `signingBytes()` MUST return the original acceptance and assigned `seq`; it MUST NOT create another message or allocate another sequence number.
- If the same idempotency key is received with different `signingBytes()` (the domain, protocol version and the eight signed fields; `signature` and raw JSON serialization are excluded), the relay MUST reject it as an idempotency conflict and MUST NOT allocate a new `seq` or return the prior acceptance. The relay MUST verify the signature before comparing, and MAY store only SHA-256(`signingBytes()`) for this purpose.
- Clients that retry MUST resend the identical stored envelope; re-sealing produces a new `messageId`, `sentAt` and ciphertext and is a new message.
- Persisting the message, its `messageId` idempotency record, and its assigned `seq` MUST be atomic.

- Unknown protocol versions and malformed/oversized frames are rejected.
- Sender identity is derived from the authenticated session; recipient identity is resolved from server-side pairing membership.

## Ordering and catch-up considerations

The pairing-wide sequence is shared by both devices. A device's catch-up cursor must track its progress through that shared sequence, not only messages whose sender is the other device. This includes accounting for the device's own submitted messages when they appear in the relay's pairing history.

Each receiving device maintains its own durable progress state; a cursor is not a shared acknowledgement state for both participants. The current Android v3 client does not consume `seq` and does not implement this catch-up contract. The cursor format, gap recovery, and interaction with APP_ACK must be specified as part of a separately versioned transport extension before implementation.

## Message/receipt schema remains pending

The current `V1__initial_schema.sql` migration defines pairing enrollment, pairing keys, challenges and sessions. It does **not** define message-envelope storage, a durable delivery queue, receipts or `APP_ACK` persistence. Those message/receipt tables belong to the later transport phase and must be designed separately.

Do not mistake the existing pairing/session migration for a message-transport schema. Finalize the message/receipt schema only after the Android v3 envelope contract, ACK extension, ordering, offline freshness/retention and pairing/key-epoch semantics have been reconciled.
