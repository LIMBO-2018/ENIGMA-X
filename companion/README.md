# ENIGMA Companion 1.6.0

ENIGMA Companion is an optional user-owned Termux or Linux/Kali service. It exposes authenticated, fixed-argument research jobs and separately bounded evidence integrations. It is **not** a generic shell, remote terminal, unrestricted exploit launcher or payload delivery service.

## Registered jobs

| Job | Fixed behavior | Requirements |
|---|---|---|
| `nmap_safe_scan` | TCP connect scan, light service/version detection, top 100 ports, one exact host | Nmap; exact Companion allowlist; app scope; confirmation |
| `nmap_os_fingerprint` | Single-host `-O` profile; top 100 TCP ports; no scripts/evasion/CIDR | Nmap; Companion UID 0; exact allowlist; app scope; confirmation |
| `nuclei_safe_scan` | Tech/misconfiguration tags; info/low/medium; rate 3; concurrency 2; Interactsh disabled | Nuclei; exact allowlist; app scope; confirmation |
| `apk_jadx` | Static JADX decompilation | JADX; APK below `ENIGMA_APK_DIR`; <=150 MB |
| `apk_apktool` | Static APKTool decode | APKTool; APK below `ENIGMA_APK_DIR`; <=150 MB |
| `metasploit_lab_status` | Version, DB status and session inventory | `msfconsole`; `ENIGMA_LAB_MODE=1`; confirmation |
| `metasploit_lab_stop_session` | Stop one explicitly selected numeric lab session and list remaining sessions | `msfconsole`; `ENIGMA_LAB_MODE=1`; numeric current session ID; confirmation |
| `wifi_monitor_metadata_capture` | 5–20 second monitor-mode capture for one allowlisted interface/BSSID; timestamp/subtype/RSSI fields only | `tshark`; `ENIGMA_WIFI_CAPTURE_ENABLED=1`; exact interface and BSSID allowlists; confirmation |

No Metasploit module/exploit launch, arbitrary console command, interactive shell, payload generation/deployment, credential attack or post-exploitation channel is exposed. Wi-Fi capture does not write PCAP files or export payloads, handshakes, credentials or application data; it does not inject, deauthenticate or disrupt frames.

## Runtime and system profile

- `GET /v1/health` reports service version, environment, platform, architecture and protocol.
- `GET /v1/capabilities` reports fixed tool paths, active actions, configuration states and system profile.
- `GET /v1/system/profile` returns platform, architecture/ARM64, distro, process UID/elevation and package-manager detection.

UID 0 means the **Companion process** is running as root. It does not prove the Android phone's root state or satisfy app-side authorization/scope requirements by itself.

## Research endpoints

All routes require a valid bearer token. Evidence paths must resolve below `ENIGMA_EVIDENCE_DIR`; JADX paths must resolve below `ENIGMA_OUTPUT_DIR`.

| Endpoint | Input | Behavior |
|---|---|---|
| `POST /v1/research/web-safe-assessment` | `url`, optional `parameter`, exact `confirmation` | Four bounded GET-only smoke checks: SQL error disclosure canary, inert XSS marker reflection, anonymous endpoint access and random non-existent path sentinel. No credentials, cookies, redirects, SQL execution, script execution, sensitive file read or mutation. SSRF remains manual lab verification. |
| `POST /v1/research/har-review` | `evidencePath` | Offline HAR header/cookie review; secret values are not emitted |
| `POST /v1/research/openapi-review` | `evidencePath` | Static OpenAPI security requirements and URL/object-like parameter review |
| `POST /v1/research/pcap-analysis` | `evidencePath` | Classic PCAP parser; `.pcapng` uses tshark selected metadata fields |
| `POST /v1/research/log-correlation` | `evidencePath` | Local IP/domain indicator frequencies; no raw log lines |
| `POST /v1/research/threat-lookup` | `ip` | Optional AbuseIPDB v2 public-IP lookup; private/reserved IPs skipped |
| `POST /v1/research/subdomain-enum` | `domain` | Passive crt.sh Certificate Transparency names; exact domain allowlisted |
| `POST /v1/research/dns-intelligence` | `domain` | Google Public DNS JSON A/AAAA/MX/NS/TXT/CAA/SOA answers |
| `POST /v1/research/cve-matching` | `cpe` | NVD CVE API 2.0 applicability query using a full CPE 2.3 identifier |
| `POST /v1/research/exploitdb-search` | `query` | SearchSploit local reference metadata only |
| `POST /v1/research/topology-review` | `evidencePath` | Nmap XML host/address/open-port/service summary |
| `POST /v1/research/manifest-review` | `evidencePath` | Decoded Android manifest permission/component/configuration review |
| `POST /v1/research/payload-analysis` | `evidencePath` | SHA-256, magic format, entropy and bounded strings; no execution |
| `POST /v1/research/jadx-behavior-review` | `analysisPath` | Static source-pattern indicators from JADX output; no runtime verdict |
| `POST /v1/research/wireless-capabilities` | `{}` | Fixed read-only `iw list` driver capability inspection |
| `POST /v1/research/evidence-register` | `evidencePath`, optional case metadata | SHA-256 hash-link journal record, signed using local Ed25519 private key |
| `POST /v1/research/evidence-verify` | `{}` | Check sequence/linkage, record hashes, signatures and evidence file bytes |
| `POST /v1/research/evidence-public-key` | `{}` | Export the Ed25519 public key and SHA-256 fingerprint |
| `POST /v1/research/evidence-timestamp` | `{}` | Optional RFC 3161 timestamp over the current evidence-chain digest; verify response with configured CA file via OpenSSL |

CT names do not prove current DNS resolution. DNS answers are resolver output, not passive DNS history. NVD CPE matches are applicability leads, not proof of exploitability. SSRF is deliberately not tested against internal/metadata addresses. True IDOR validation requires a controlled two-account/two-object test design; this adapter only checks anonymous access. These web probes are smoke checks, not a full DAST scanner.

## Wireless boundaries

The Wi-Fi job runs on the Companion Linux host, not the Android phone. Monitor-mode compatibility depends on the adapter, kernel driver, permissions and channel configuration. Configure exact values:

```sh
export ENIGMA_WIFI_CAPTURE_ENABLED=1
export ENIGMA_WIFI_INTERFACE_ALLOWLIST='wlan1mon'
export ENIGMA_WIFI_BSSID_ALLOWLIST='AA:BB:CC:DD:EE:FF'
```

Capture lasts 5–20 seconds and returns only `frame.time_epoch`, `wlan.fc.type_subtype` and `radiotap.dbm_antsignal` metadata. No packet file is saved. There is no injection, deauthentication, handshake capture or disruption. Use only a WLAN you own or have explicit authorization to assess.

Android native NFC writes exactly one plain-text NDEF record to an existing writable tag after user confirmation; it replaces the previous NDEF message. It does not format tags or write arbitrary URI/command records. USB Host asks Android for permission and reads standard device/configuration descriptors only; no vendor control, HID, firmware or storage write is implemented. Both require rebuilding and validating the native Android application.

## Optional CAPE dynamic malware analysis

CAPE submission is disabled by default. A configured self-hosted CAPE instance receives the selected evidence file and executes it in its own analysis VM. ENIGMA does **not** run samples on the Android phone. Configure an isolated disposable VM, snapshots, host isolation, controlled/blocked egress, restricted management access and data retention before enabling.

```sh
export ENIGMA_CAPE_URL='http://127.0.0.1:8000'
export ENIGMA_CAPE_API_TOKEN='replace-with-a-long-token'
export ENIGMA_CAPE_SUBMIT_ENABLED=1
export ENIGMA_CAPE_ALLOW_REMOTE=0
# Optional: match the endpoints documented by your installed CAPE instance.
export ENIGMA_CAPE_SUBMIT_PATH='/apiv2/tasks/create/file/'
export ENIGMA_CAPE_STATUS_PATH_TEMPLATE='/apiv2/tasks/view/{id}/'
```

Submission requires the exact UI confirmation `SUBMIT TO MY ISOLATED CAPE SANDBOX`, a file inside `ENIGMA_EVIDENCE_DIR`, an allowlisted file extension and a 25 MB limit. Loopback HTTP is allowed; remote CAPE URLs require HTTPS and a second `ENIGMA_CAPE_ALLOW_REMOTE=1` opt-in. API paths are configurable because installed CAPE versions/configurations may differ; verify the route in your own instance's `/apiv2/` documentation before use. Mock API tests do not verify a real CAPE deployment. A sandbox score is advisory, not a final malware verdict.

## Signed evidence and independent timestamp

Set `ENIGMA_EVIDENCE_DIR` to a private evidence directory and `ENIGMA_EVIDENCE_KEY_DIR` to a separate protected key directory. Ed25519 private keys are generated locally with restrictive file permissions; the public key/fingerprint can be exported. Verification checks record linkage, record signatures and evidence file hashes.

For RFC 3161 timestamping, configure a trusted TSA and CA certificate bundle:

```sh
export ENIGMA_TSA_URL='https://your-trusted-tsa.example/rfc3161'
export ENIGMA_TSA_CA_FILE="$HOME/tsa-trust/tsa-ca.pem"
export ENIGMA_OPENSSL_PATH="$(command -v openssl)"
```

No independent timestamp is claimed unless the actual TSA token verifies. Keep the TSA response, certificate chain, public-key fingerprint and custody notes independently. Digital signatures and timestamps do not make this software a certified forensic acquisition system, WORM archive or guarantee of legal admissibility. Follow jurisdictional evidence procedures and independent custody requirements.

## Reports and plugins

- `POST /v1/reports/pdf` generates the built-in basic Latin PDF; `POST /v1/reports/pdf-unicode` uses configured local renderers and host-installed Unicode fonts.
- `POST /v1/reports/pdf-unicode` generates a Unicode PDF using either a configured local WeasyPrint executable (`ENIGMA_PDF_WEASYPRINT`) or headless Chromium/Chrome/Edge (`ENIGMA_PDF_BROWSER`). Install a Myanmar font such as Noto Sans Myanmar or Pyidaungsu on the Companion host. The internally generated HTML escapes user fields and uses local CSS; the Chromium path disables JavaScript and background network access.
- `POST /v1/reports/html` writes an escaped UTF-8 report as a fallback.
- `POST /v1/plugins/inspect` and `/v1/plugins/run` require an exact trusted hash and local plugin policy; run also requires Python, bubblewrap and prlimit. Validate sandbox behavior on the actual host before trusting it.

## Termux on the same Android phone

Install Node.js and OpenSSL:

```sh
pkg update
pkg install nodejs openssl -y
node --version
```

Copy this `companion/` directory to `~/enigma-companion/`. Set the evidence, APK, output, report and key folders, then start the service:

```sh
mkdir -p ~/enigma-evidence ~/enigma-apks ~/enigma-output ~/enigma-reports ~/enigma-keys
cd ~/enigma-companion
export ENIGMA_ALLOWED_TARGETS='your-authorized-domain.example,192.0.2.10'
export ENIGMA_EVIDENCE_DIR="$HOME/enigma-evidence"
export ENIGMA_EVIDENCE_KEY_DIR="$HOME/enigma-keys"
export ENIGMA_APK_DIR="$HOME/enigma-apks"
export ENIGMA_OUTPUT_DIR="$HOME/enigma-output"
export ENIGMA_REPORT_DIR="$HOME/enigma-reports"
node server.mjs
```

The server binds to `127.0.0.1:8765` and prints a random bearer token if none was supplied. Keep Termux running. In ENIGMA X → Settings → Native Runtime & Companion, enter `http://127.0.0.1:8765`, paste the token and test. A normal No-Root Termux process has nonzero UID, so Nmap OS fingerprinting and Wi-Fi monitor capture will be unavailable unless the host actually provides the required permissions/driver; Root indicators on Android do not bypass the Companion's own checks.

## Linux / Kali Companion

Install only the tools required from trusted distribution repositories. Check availability:

```sh
command -v nmap nuclei msfconsole jadx apktool searchsploit tshark iw openssl chromium
```

Set the environment folders and provider keys before startup. For remote connections, configure TLS and a firewall; never expose the service or CAPE management API directly to the public internet.

Child processes use fixed executable/argument profiles, `shell: false`, timeouts, concurrency limits and bounded output. No arbitrary shell route exists. All target-scoped active jobs require the app scope and exact Companion host allowlist.


## v1.4.0 API hardening and additional evidence routes

- Authentication failures and authenticated requests have independent in-memory per-client rate limits. These are process-local, not a distributed proxy/WAF control. Configure trusted proxy handling before deployment behind a reverse proxy.
- JSON responses include restrictive content/frame/resource headers.
- Nmap extended safe scan is fixed to one exact allowlisted host and top 1000 TCP ports; it does not accept arbitrary Nmap arguments, CIDR or NSE scripts.
- `/v1/research/nuclei-results` parses a previously imported JSONL evidence file and suppresses query values and request/response bodies. A Nuclei match remains unverified until manually reproduced.
- Web safe assessment adds a response-header baseline to its existing bounded GET requests without additional probes.


## v1.5.0 network evidence improvements

PCAPNG analysis now includes bounded TLS SNI, handshake-version and record-version metadata when tshark provides those fields. SNI may disclose visited hostnames; review and redact before sharing. TLS 1.3 can use 0x0303 as a legacy record-layer version, so the record field is labelled as a TLS 1.2 / TLS 1.3 legacy value and is not used alone to infer the negotiated protocol. No packet payloads, decrypted content, HTTP paths or credentials are exported. The OpenAPI reviewer also reports missing response definitions, missing operation IDs and path parameters not marked required. These are specification-quality and review indicators, not runtime vulnerability confirmations.


## v1.6.0 signed JSON reports

- `POST /v1/reports/json-signed` accepts `{ "report": { ... } }` and returns a canonical JSON envelope signed with the local Ed25519 key held by the Companion. The app never receives the private key.
- `POST /v1/reports/json-verify` accepts `{ "envelope": { ... } }` and checks the payload SHA-256, public-key fingerprint and Ed25519 signature.
- Payload is limited to 100 KB; arrays, object properties and nesting are bounded. Object keys are sorted deterministically; array order is preserved.
- The public key is embedded for portability, but identity trust requires preserving the SHA-256 fingerprint through an independent trusted channel. `signedAt` is the Companion host clock, not an independent timestamp. Configure and verify RFC 3161 separately when independent time evidence is required.
