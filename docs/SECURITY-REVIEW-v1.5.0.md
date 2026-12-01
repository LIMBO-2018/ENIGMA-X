# ENIGMA X v1.5.0 — Security Review

## New data fields

- PCAPNG parser requests only selected tshark fields: protocol stack, addresses/ports, frame length, DNS query name, TLS SNI, handshake version and record version.
- Input is constrained to regular `.pcapng` files below `ENIGMA_EVIDENCE_DIR`, size-limited, time-limited and packet-limited.
- Output is bounded to capped protocol/flow/DNS/TLS summaries. Packet bodies, credentials, decrypted data and HTTP paths are not exported.
- TLS SNI is sensitive metadata because it can reveal hostnames. Review before sharing evidence. The TLS record-layer 0x0303 value is labelled as a TLS 1.2 / TLS 1.3 legacy record value; it must not be interpreted by itself as proof that the negotiated protocol is TLS 1.2.
- OpenAPI checks inspect a user-supplied document only; they make no requests to the API described by that document.

## Residual risks

- Metadata field availability and spelling can vary by tshark release and protocol/capture features.
- OpenAPI documentation findings do not confirm deployed runtime behavior.
- The Companion still requires HTTPS for remote use and secure local secret/key management.
- Android build, signing, third-party services and hardware are not verified in this source environment.

## Review decision

Source candidate only. No APK build, live external provider validation or device certification is claimed.
