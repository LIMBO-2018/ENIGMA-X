# ENIGMA X v1.4.0 — Security Review

## Implemented controls

- Companion uses bearer-token authentication and fixed registered actions; no arbitrary shell endpoint is exposed.
- Authentication failures and authorized requests have in-memory rate limits.
- The extended Nmap action fixes its target to an exact allowlisted host and fixes port coverage to top 1000 TCP ports.
- Nuclei JSONL parsing is bounded and does not export scanner request/response bodies; query strings are removed from matched URLs.
- Web checks use only the existing bounded unauthenticated GET probes and do not follow redirects.
- Security header review is passive analysis of those responses.

## Residual risks / deployment requirements

- In-memory limits reset when Companion restarts and do not coordinate across multiple processes. Reverse proxies must be configured carefully; do not trust arbitrary forwarded client-IP headers.
- Bearer token and remote HTTPS termination remain operator responsibilities.
- Nmap/Nuclei output needs analyst review; scanner findings are not proof of exploitability.
- Run only against explicitly authorized assets. Current checks do not perform invasive SQL extraction, script execution, internal SSRF access, cross-account IDOR, or sensitive file reads.
- Android native code, physical radios, CAPE, TSA and external providers remain unverified unless their deployment checklists are completed.

## Review decision

Source candidate only. No APK build, signing, penetration test certification or physical-device result is claimed.
