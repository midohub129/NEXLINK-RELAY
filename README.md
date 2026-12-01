# NEXLINK Relay

A Kotlin/Ktor modular-monolith relay for authenticated, end-to-end encrypted device-to-device message delivery.

## Architecture baseline

- Clients retain local data and encrypt message payloads before transmission.
- The relay authenticates devices, validates active pairings and epochs, and routes opaque ciphertext only.
- `RELAY_ACCEPTED` is emitted only after the message and delivery record are committed to PostgreSQL.
- `APP_ACK` is emitted by the recipient only after the application has durably stored the envelope locally.
- Delivery is at-least-once; clients and server enforce idempotency. The system does not claim exactly-once network delivery.

## Initial stack

- JDK 21, Kotlin, Ktor WebSockets
- PostgreSQL, Flyway, HikariCP
- Gradle Kotlin DSL
- Docker Compose for local development

## Status

Architecture and repository scaffold are in progress. This is not production-ready and does not yet expose a functioning authenticated relay.

See `docs/ARCHITECTURE.md`, `docs/PROTOCOL.md`, `docs/SECURITY.md`, and `docs/OPERATIONS.md`.
