# Local Operations

## Requirements
JDK 21 and Docker Compose.

## Start PostgreSQL
1. Copy `.env.example` to `.env`.
2. Replace the local database password with a strong random value.
3. Run `docker compose up -d postgres`.

## Run the service
Run `./gradlew run` after adding the Gradle wrapper, or use an installed Gradle 8.10+ distribution with `gradle run`.

The current application exposes:
- `GET /health/live`: process liveness only.
- `GET /health/ready`: temporary STARTING response; not a database readiness check yet.

Do not expose this scaffold to the public internet. It has no authentication or message relay implementation yet.
