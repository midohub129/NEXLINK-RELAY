# Operations

Replaces the earlier scaffold notes. Covers H1 of the R-HTTP contract (challenges, create, activate, confirm).
The relay is NOT ready for real users: see "What H1 is and is not".

## Requirements
JDK 21, PostgreSQL 17, and (for local use) Docker Compose.

## What H1 is and is not
H1 is the **foundation of the HTTP contract**, not a production-complete pairing cycle.
- Included: `POST /v1/auth/challenges`, `POST /v1/pairings`, `POST /v1/pairings/{id}/activate`, `POST /v1/pairings/{id}/confirm`.
- Included in H2: `status` (recovery from a lost response; the admin learns the linked key through it). Included in H3: `revoke`. Not included: sessions (H4), WebSocket and messages.
- Pairing must not be offered to real users before H3 is accepted and reviewed (decision D-H15).

## Database: roles and schema (the service never migrates)
Two roles. The migrator owns the schema and runs DDL in a separate deployment step; the service connects
as `relay_app`, which has data access only.

```sql
-- as a database administrator
CREATE ROLE relay_migrator LOGIN PASSWORD '<generate>' NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE ROLE relay_app      LOGIN PASSWORD '<generate>' NOSUPERUSER NOCREATEDB NOCREATEROLE;
GRANT CONNECT ON DATABASE nexlink_relay TO relay_migrator, relay_app;
GRANT CREATE, USAGE ON SCHEMA public TO relay_migrator;
```

Migrate with Flyway as `relay_migrator`, from `app/src/main/resources/db/migration`
(Flyway CLI or container, `flyway migrate`; `clean` stays disabled). Then, as `relay_migrator`:

```sql
GRANT USAGE ON SCHEMA public TO relay_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO relay_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO relay_app;
REVOKE CREATE ON SCHEMA public FROM relay_app;
ALTER DEFAULT PRIVILEGES FOR ROLE relay_migrator IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO relay_app;
```

Releases are forward-only; take a backup before every schema change. Passwords are never committed
(`.env.example` is a template only).

## Configuration
| Variable | Meaning |
|---|---|
| `POSTGRES_USER`, `POSTGRES_PASSWORD` | the `relay_app` role |
| `DATABASE_URL` or `POSTGRES_DB` (+ `DB_HOST`, `DB_PORT`) | database location |
| `RELAY_PUBLIC_ORIGIN` | canonical public origin (`https://host[:port]`); part of every proof; never taken from the `Host` header |
| `TRUSTED_PROXY_CIDRS` | optional, comma separated. Empty by default: the direct peer address is the abuse-limit source and `X-Forwarded-For` is ignored |
| `PORT` | default 8080 |

Without the database settings and `RELAY_PUBLIC_ORIGIN` the pairing routes are not installed.
Behind a reverse proxy, `TRUSTED_PROXY_CIDRS` must list it; otherwise every client shares the proxy's address
and the per-source limits apply to all of them together (a deployment misconfiguration).

## Readiness
- `GET /health/live`: process only.
- `GET /health/ready`: `200` only when the database answers **and** the schema is healthy. A schema problem
  gives `503` with `database: SCHEMA_MISMATCH` and no detail. Pairing requests are refused (`503`) in that state.
- Schema health (checked once at startup in a background thread, which never fails the startup, then re-evaluated on demand
  at most every 60 s, read-only; there is no periodic background re-check): the Flyway history is readable;
  no failed, pending, unknown-to-the-code or checksum-mismatching migration; the recorded versions, ordered numerically, have
  no missing whole number between the smallest and the largest (S6; a gap such as 1,3 is refused; the starting version, decimal
  versions and installation order are not part of the rule); the core tables exist.
  The service never migrates and never runs DDL; the check only reads.
  Order of work per request: the shape of the request is checked first (415/400, no database, no schema check, no engine), then
  the schema health (503 when unhealthy), then limits and the database. A malformed request gets 400/415 whatever the schema state.
  The table check is partial drift detection only. Constraints and triggers are covered by the migration step and the schema tests.

## Abuse limits (initial values, tunable by measurement)
Challenge issuance, 10-minute sliding window: L1 60 per source (create + activate), L2 90 per source and pairing
(confirm), L3 150 per pairing across sources, L4 600 per source, L5 5000 open challenges, L6 20 revoke challenges per source (own bucket, outside L2-L4). Exceeding any gives `429` with `Retry-After`.
L1-L4 counters are in memory (single relay instance). L5 is decided in the database: the room check and the
issuance run while a transaction-scoped PostgreSQL advisory lock is held (lock timeout 3 s), so the cap holds under concurrency
and across several relay instances on one database. Nothing is reserved: capacity is used only by a committed challenge row,
and a consumed or expired challenge frees it at once (purging is housekeeping). Wrong enrollment codes are throttled by the engine (10 per pairing,
30 per source per 10 minutes); its `Retry-After` is the window length (600 s) because the engine does not expose the exact time.
Request bodies are limited to 8 KiB while they are read (also without `Content-Length`, e.g. chunked); a larger body gets
`400` and the rest is not read. Duplicate JSON keys are refused with `400`. Expired challenges are purged every 5 minutes, in batches of 1000, once they are 10 minutes past expiry.

## Local run
1. Copy `.env.example` to `.env` and set a strong random password.
2. `docker compose up -d postgres`.
3. Apply the schema with Flyway (see above), then `./gradlew run`.

Request and response shapes: `docs/HTTP_CONTRACT_H1.md`. Do not expose this service to the public internet yet.

## Security notes for later review
- Malformed requests (415/400) are answered before the schema check and before the abuse limits, so they are **not counted**
  by L1-L4 and are not throttled by the relay itself. They cost no database access, only parsing of at most 8 KiB. Flooding
  with them must be limited at the edge (reverse proxy / firewall) until a decision is made to count them. Not changed in H1.
