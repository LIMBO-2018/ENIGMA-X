# ENIGMA X v1.6.0 — Remaining Verification Work

- [ ] On Fujitsu Windows, install Node.js 22, pnpm 9.12.0, JDK 17 and Android SDK Platform/Build Tools 36.
- [ ] Run `pnpm install`, `pnpm test:companion`, `pnpm audit:release`, `pnpm check` and `pnpm test`.
- [ ] Run `pnpm android:doctor` and `pnpm android:build:debug`; verify APK SHA-256 sidecar.
- [ ] Install on Redmi K80 Pro and complete the v1.6.0 physical device checklist.
- [ ] Independently verify a signed JSON report's Ed25519 signature and public-key fingerprint; keep the fingerprint in a separate trusted location.
- [ ] Validate real tshark PCAPNG output, CAPE server, RFC 3161 TSA, AbuseIPDB, monitor-mode adapter, NFC tag and USB host hardware only when configured.
- [ ] Complete full security review and release sign-off after all critical/high defects are resolved.
