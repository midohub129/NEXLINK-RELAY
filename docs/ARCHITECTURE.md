# NEXLINK Relay — Architecture Baseline 0.1

## Purpose
A centrally operated relay transports opaque end-to-end encrypted envelopes between independently paired devices, including when the recipient is offline. Each Android client remains local-first and owns encryption/decryption and durable local storage.

## Deployment shape
Start as a Kotlin/Ktor modular monolith backed by PostgreSQL. Use WebSocket Secure (WSS) at the edge and TLS for database/network links. Redis and microservices are intentionally deferred.

```text
Device A (Room, Outbox, E2EE)
        |
       WSS
        |
Relay: Transport -> Authentication -> Pairing/Epoch checks
        -> Protocol validation -> Router -> Durable queue
        -> Delivery/ACK coordination
        |
   PostgreSQL
        |
Relay delivery -> WSS -> Device B (Inbox, Room, APP_ACK)
```

## Module boundaries
- transport: WebSocket/HTTP lifecycle, frame limits, connection registry.
- protocol: versioned message DTOs and strict validation.
- auth: device authentication, session issuance and revocation.
- devices: device identity and status.
- pairings: membership, state, epoch and revocation checks.
- routing: resolve the recipient from server-side pairing records.
- delivery: durable queue, retry policy, expiry and ordering.
- acknowledgements: distinguish relay persistence from application receipt.
- persistence: repositories, transactions and Flyway migrations.
- security: TLS assumptions, rate limits, secret handling and audit events.
- observability: structured logs, metrics and health probes.

## Non-negotiable send transaction
1. Authenticate the sender.
2. Confirm the pairing is ACTIVE, sender is a member, recipient is the other member, and supplied epoch equals the current epoch.
3. Validate envelope size, identifiers and sequence policy.
4. In one PostgreSQL transaction, insert the opaque ciphertext and its QUEUED delivery receipt. Enforce idempotency with the unique sender/message key.
5. Commit.
6. Only after commit return RELAY_ACCEPTED.

The server must never accept a client-supplied arbitrary recipient as authority. Resolve it from the pairing record.

## Delivery and ACK
Delivery is at-least-once. Retries may produce duplicate frames; clients deduplicate by stable message identity. The recipient sends APP_ACK only after the envelope is durably stored in its local Inbox. The relay then persists the receipt and returns ACK_CONFIRMED. RELAY_ACCEPTED means server durability, not recipient delivery.

## Revocation
Check pairing state and epoch both when accepting and when delivering. Revocation blocks future routing/delivery attempts. It cannot retract plaintext already received or decrypted by a device.

## Explicitly deferred
No server-side decryption, no exactly-once network guarantee, no multi-service split, no Redis dependency, no large-file transport, and no production endpoint for SEND_ENVELOPE until authentication and pairing enforcement are implemented and tested.
