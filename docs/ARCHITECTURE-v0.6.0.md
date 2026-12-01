# ENIGMA X v0.6.0 — Advanced Systems

This is an in-place upgrade from v0.5.0. The Expo Router application, scope system, Native Runtime, Companion v4, v0.4 execution adapters and v0.5 Research Engines remain in place.

## Advanced Engines

- **Automation:** only three registered, local-evidence workflows (`web_evidence_review`, `network_evidence_triage`, `log_triage`). No user-supplied commands, dynamic steps, or remote target automation.
- **Python Plugin Engine:** plugin manifests are constrained to `python3`, `network: false`, and `offline:json-input`. Execution requires an exact SHA-256 trust entry plus Python 3, bubblewrap and prlimit. The sandbox uses a separate network namespace, read-only system mounts, a temporary writable area, process/CPU/address-space/file-size limits, a five-second wall timeout, and bounded JSON input/output. If the host lacks the required sandbox tools, the plugin is inspection-only and execution remains blocked.
- **AI Security:** optional OpenAI-compatible HTTPS endpoint configured only on the Companion host. The mobile app never receives provider keys. Only explicitly submitted finding title, severity, redacted evidence summary and question are sent. Raw HAR/PCAP/log content is not uploaded. Output is advisory and not proof of exploitability.
- **PDF Report:** a minimal local PDF 1.4 renderer writes into `ENIGMA_REPORT_DIR`, with exclusive file creation and mode 0600. Current built-in Helvetica renderer is basic Latin only; Myanmar/Unicode font embedding, attachments, and direct in-app file download remain pending.

## Data boundaries

Evidence input is read from `ENIGMA_EVIDENCE_DIR`; reports are written to `ENIGMA_REPORT_DIR`; plugins are read from `ENIGMA_PLUGIN_DIR`. Keep each path dedicated to ENIGMA X and restrict OS filesystem permissions to the Companion service account. Never point evidence or plugin directories at a home directory or broad filesystem root.

AI provider secrets and plugin trust hashes belong in the Companion host environment, never `EXPO_PUBLIC_*`, app config `extra`, source control, or mobile storage.

## Status

Source implementation and Node-based tests exist. Full `pnpm check`, Vitest, an end-to-end sandboxed plugin run, Android/Kotlin compilation, APK build and physical-device validation have not been verified in this environment.
