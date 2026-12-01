# Security Baseline

- End-to-end encryption occurs on clients; relay stores and forwards ciphertext only.
- Never store private decryption keys or plaintext payloads on the relay.
- Store only token hashes/references, never raw long-lived bearer tokens.
- Require WSS in deployed environments and TLS for PostgreSQL connections.
- Authenticate every connection and authorize every message against current device, pairing and epoch state.
- Apply per-device rate limits, connection limits, frame-size limits, strict schema validation and bounded queues.
- Do not log tokens, ciphertext, private keys or message contents. Use correlation IDs.
- Make revocation fail closed; invalidate sessions and prevent delivery for revoked pairings.
- Keep security-sensitive transitions auditable without recording secrets.

This is a design baseline, not a completed security assessment. Authentication, key lifecycle, abuse controls and deployment hardening remain to be implemented and independently tested.
