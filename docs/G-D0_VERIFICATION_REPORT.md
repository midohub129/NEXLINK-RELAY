# G-D0 Verification Report — Android interoperability fixture

**Status: G-D0 technical verification: PASSED**

Formal project-gate closure and the transition to implementation (D0 tests) remain separate project decisions.
This report records evidence only. It changes no code, schema, migration, test or fixture.

- Date of the Android-versus-Relay comparison: 2026-12-09
- Repository: `midohub129/NEXLINK-RELAY`
- `main` at the time of writing: `b81c1b0066a5a0bd062fe0b90dfdbbc171561566`

## 1. Question

Is the public part of the Relay copy of the Android interoperability fixture identical to what the Android
CI produced? (Project scope document `RELAY_PHASE2B_C_SCOPE_FINAL`, section 5.1 and gate G-D0; that document is not stored in this repository.)

## 2. Chain of origin

| Item | Value |
|---|---|
| Generator | `AndroidV3InteropFixtureTest` (Android instrumentation test) in `midohub129/NEXLINK` at `6cc1a204fa2fca310889a98f8b91478a8cb63305` |
| Key template | `KeyManagement.SIGNING_KEY_TEMPLATE_NAME` = `ED25519` (Tink, output prefix TINK) |
| Signed bytes | Android `RelayEnvelope.signingBytes` (Protocol v3) |
| Android CI run | `46698726403` (workflow "Android build", branch `test/android-v3-relay-interop`, conclusion: success, 2026-12-01) |
| Artifact | `android-v3-interop-fixture`, artifact id `15516255839` (exported from logcat by the workflow) |
| Relay copy | `app/src/test/resources/interop/android-v3-interop-fixture.json` on `test/android-v3-relay-interop`; history: `0f1448d` (added), `69c0f1d` (HPKE private key restored), `74dfda3` (stray closing brace removed) |

The Relay copy was edited after it was added, so the comparison below was needed to show that the public
parts still equal the Android artifact.

## 3. Method

1. The Android artifact was downloaded by the project owner on the owner's machine.
2. A sanitising step removed the recipient HPKE private keyset field before any comparison; the Relay copy
   was sanitised the same way. The comparison tool also refuses any input that still contains that field.
3. Both sanitised files were compared on the public fields only, by canonical hashing and by decoded bytes.

Public fields compared: `fixtureFormatVersion`, `generatedBy`, `warning`, `senderSigningPublicKeysetBase64`,
`plaintextUtf8`, and in `envelope`: `protocolVersion`, `messageId`, `pairingId`, `keyEpoch`, `senderDeviceId`,
`recipientDeviceId`, `messageType`, `sentAt`, `ciphertext`, `signature`.

Canonical form: the selected fields as one JSON object, keys sorted, separators `,` and `:`, no ASCII escaping,
UTF-8; the digest is SHA-256 of those bytes.

## 4. Evidence

Android sanitisation (reported by the owner):

```
Private field removed: True
Output permissions: 0600
Public fields retained: envelope, fixtureFormatVersion, generatedBy, plaintextUtf8, senderSigningPublicKeysetBase64, warning
JSON object: True
Private field absent: True
```

Comparison output:

```
file A bytes: 1041
file B bytes: 1041
public subset A sha256: 17ccafa4ea72ce718bf28f212e3d5bd94e7404a7ba4fb1e935ec67b5ebe697ed
public subset B sha256: 17ccafa4ea72ce718bf28f212e3d5bd94e7404a7ba4fb1e935ec67b5ebe697ed
Signing public key decoded bytes equal: True
Signature decoded bytes equal: True
IDENTICAL public parts
```

Canonical public SHA-256 (both sides): `17ccafa4ea72ce718bf28f212e3d5bd94e7404a7ba4fb1e935ec67b5ebe697ed`.
This equals the reference value computed beforehand from the Relay copy at `201fd85`.

Public structure of the sender signing keyset (derived from the Relay copy, independent of the comparison):

| Item | Value |
|---|---|
| Keyset length | 115 bytes, one key, status ENABLED, output prefix TINK, key material ASYMMETRIC_PUBLIC (3) |
| Tink key id | 2273071780 |
| Raw Ed25519 public key | `7d45fd8bdc5e7b90c92735baa21f5b1a22957f6edf39f56bae226f79e2db172c` |
| Key fingerprint (`NEXLINK-KEY-FP` v1) | `650f40ced0a1fb994b25136b1ee12cba76aa7eb2d4ee69fccca853c0e248dd36` |
| Signature | 69 bytes: `01` + key id (`877c52a4`) + 64-byte Ed25519 signature |

## 5. What the comparison establishes

- The canonical public SHA-256 of the Android artifact and of the Relay copy are identical.
- The decoded sender signing public key bytes are identical.
- The decoded signature bytes are identical.
- All selected public field values are identical.
- The expected reference fingerprint was reproduced.

## 6. Limitations (not established by this comparison)

- Ed25519 signature cryptographic validity. (The Relay copy's signature was checked separately on 2026-12-09
  with an independent implementation, and the Relay interop test checks it with Tink; that is not a result of
  this comparison.)
- HPKE recipient-side decryption success.
- Actual Android-to-Relay network transport.
- End-to-end application behaviour.

These remain separate verification tasks. The fixture also carries a test-only key and says so in its
`warning` field; it must never be used in production.

## 7. Security note

This report contains only public values and digests. The original Android fixture and any file containing
the recipient HPKE private keyset field were not uploaded, and the existing Relay fixture was not modified.
