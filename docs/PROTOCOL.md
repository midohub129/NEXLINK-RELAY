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
- Ordering is scoped per sender within a pairing and allocated transactionally by the relay. Android v3 does not currently expose a sequence number to the application.
- Unknown protocol versions and malformed/oversized frames are rejected.
- Sender identity is derived from the authenticated session; recipient identity is resolved from server-side pairing membership.

## No schema migration yet

The existing initial SQL migration remains a draft. Do not finalize or apply it until the Android v3 contract, ACK extension, ordering, offline freshness/retention and pairing/key epoch semantics have been reconciled.
