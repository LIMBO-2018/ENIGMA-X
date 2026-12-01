# ENIGMA X v1.5.0 — Protocol Metadata & API Contract Review

## Changes

- PCAPNG/tshark analysis adds bounded TLS SNI, TLS handshake version and TLS record version summaries.
- TLS protocol version codes are normalized to human-readable labels where known.
- No packet payload, decrypted content, credentials or HTTP paths are exported by the new metadata fields.
- OpenAPI static review flags missing response definitions, missing operation IDs and path parameters not marked `required: true`.
- UI capability descriptions disclose SNI privacy implications and the limits of metadata-only traffic review.

## Validation

- Companion Node test suite: **57/57 passed**.
- New PCAPNG test injects a fake tshark process to validate the field parser and redaction boundary.
- New OpenAPI test validates the three contract-quality finding types.
- Full semantic TypeScript check, app test suite, Android build and physical-device testing remain outstanding.

## Limitations

TLS SNI may be absent due to encrypted ClientHello, protocol version, capture point or missing handshake packets. TLS 1.3 commonly uses 0x0303 in the legacy record-version field, so record-version summaries explicitly label this as a TLS 1.2 / TLS 1.3 legacy record value; only the handshake-version field is treated as a negotiated-version indicator. Version fields may be missing or repeated depending on capture/tshark version. This is metadata review, not TLS decryption or complete protocol dissection.
