# Relay Protocol — Draft v1

All frames are versioned JSON messages over WSS. Ciphertext is opaque to the relay. Production DTOs must use strict parsing, bounded fields and an explicit protocol version.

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

## Envelope fields (draft)
- protocolVersion
- messageId (stable idempotency key)
- pairingId
- epoch
- sequenceNumber
- ciphertext (base64url)
- metadata (strict allowlist; never secrets)

The relay derives sender identity from the authenticated session and recipient identity from the active pairing. Client-supplied sender/recipient identifiers are not trusted.

## Semantics
- RELAY_ACCEPTED is sent only after the database transaction commits.
- APP_ACK is separate and must follow durable local Inbox storage.
- Retries are expected; deduplication is mandatory.
- Ordering is scoped to a pairing and must be enforced transactionally.
- Unknown protocol versions and malformed/oversized frames are rejected.
