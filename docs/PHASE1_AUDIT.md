# Phase 1 Audit — current state of `main` (b81c1b0)

Scope: read-only audit plus the foundation fixes listed under "Changes in this branch".
No authentication, sessions, relay endpoints, schema or protocol change is included.

## What existed on `main`
| Item | State |
|---|---|
| `Application.kt` | `embeddedServer` with two routes; `/health/ready` returned a fixed string |
| `application.conf` | referenced `ApplicationKt.module`, which did not exist (config launch path broken) |
| JSON responses | `call.respond(mapOf(...))` with no ContentNegotiation installed |
| Database | HikariCP, PostgreSQL driver and Flyway declared; **none used in code** |
| Migration `V1__initial_schema.sql` | draft, never applied; PROTOCOL.md says not to finalize it yet |
| Tests / CI | none on `main` |
| Gradle wrapper | absent (`OPERATIONS.md` says so) |

## Gaps against the Android v3 contract (not fixed here; need decisions)
These come from `docs/ANDROID_CONTRACT.md` on `feature/android-v3-contract` compared with `V1__initial_schema.sql`.
1. **Identifiers.** Android ids (`pairingId`, `senderDeviceId`, `recipientDeviceId`) are free-form strings; the draft schema uses UUID keys.
2. **Signing key.** `devices` stores only `identity_key_fingerprint`; verifying an Ed25519 signature needs the sender's public keyset per pairing.
3. **Envelope storage.** The draft has no columns for `messageType`, `sentAt` or `signature`, and `ciphertext` is `BYTEA` while the contract signs the Base64 text. Storing the original envelope opaquely is required to re-deliver it unchanged.
4. **Epochs.** Schema `epoch` is a pairing epoch; Android `keyEpoch` is the recipient key generation. They must stay separate.
5. **Ordering.** Schema has `UNIQUE (pairing_id, sequence_number)`; PROTOCOL.md says ordering is per sender within a pairing. Needs one decision.
6. **Freshness vs offline queue.** Android rejects messages older than 10 minutes (and >2 minutes in the future). Queued delivery after that window is rejected by the client regardless of server retention.
7. **Typed frames.** Android parses every inbound text frame as a bare v3 envelope; `RELAY_ACCEPTED`, `APP_ACK`, `DELIVER_ENVELOPE` are roadmap names only.
8. **Authentication.** Android's `AuthManager` has no defined enrollment, token endpoint or response format. Phase 2 cannot be finished from the Relay side alone.

## Changes in this branch
- `module()` now exists and matches `application.conf`; `main()` uses it.
- ContentNegotiation (kotlinx JSON) installed; responses are `@Serializable` DTOs.
- `/health/live`: process liveness only, never touches the database.
- `/health/ready`: real database check; `200` when PostgreSQL answers, `503` when it does not or is not configured. Error details are not returned, and credentials are redacted from `toString`.
- Pool creation does not fail startup; an unreachable database is reported by readiness.
- Pool is closed on application stop.
- Service tests are separate from the interoperability tests (`HealthEndpointsTest`, `PostgresReadinessIntegrationTest`).
- CI workflow with a PostgreSQL 17 service container. In CI a missing database fails the build instead of skipping.

## Not done in Phase 1
Flyway is not run at startup, the schema is untouched, no Gradle wrapper was added, and there is no Docker image. Testing graceful shutdown beyond pool closure and connection-setting review of a deployed environment are not covered.

## Merge note
`feature/android-v3-contract` and `test/android-v3-relay-interop` also edit `build.gradle.kts`; expect a small conflict when they are combined.
