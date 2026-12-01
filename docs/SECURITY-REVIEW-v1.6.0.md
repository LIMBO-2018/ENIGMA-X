# ENIGMA X v1.6.0 — Security Review

## Signed JSON report

- Report signing uses the existing local Ed25519 key management in `forensics-engine.mjs`.
- Private key remains on the Companion host with restrictive file permissions; it is never returned to the mobile app.
- The canonical payload is bounded to 100 KB, maximum nesting depth 24, arrays up to 5,000 entries and objects up to 1,000 properties.
- Object property names are sorted deterministically; arrays preserve input order.
- The envelope carries SHA-256, Ed25519 signature, public key PEM and public-key fingerprint.
- Verification re-canonicalizes the payload, checks its digest, checks that the embedded public key matches the stated fingerprint and validates the signature.
- The envelope is not an identity proof unless the fingerprint is checked through a separate trusted channel.
- `signedAt` uses local Companion system time; it is not an independent timestamp.

## API / report controls

- Companion authentication and request limits apply to signing and verification routes.
- Request JSON remains size-limited; invalid/oversize reports are rejected.
- Report payload content must be reviewed before sharing. The signed report may contain scope, hostnames, IOC values, authorization references and audit history.
- RFC 3161 timestamp operation remains a separate optional action; configure a trusted TSA and CA trust file to verify the token.

## Residual risks

- The existing key directory is local to the Companion. Back it up securely and protect it from unauthorized modification.
- Public-key inclusion is for portability; trust requires independently preserved fingerprint.
- No HSM, remote signing service, WORM storage or certified forensic acquisition process is included.
- Android compilation, code signing, physical device behavior, CAPE, TSA and wireless hardware have not been verified in this environment.

## Review decision

**Source implementation candidate only.** Do not label as production or device verified until build, signing, external integration and physical-device checklist are complete.
