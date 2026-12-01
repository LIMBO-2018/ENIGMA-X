# ENIGMA X v0.4.0 — Real Tool Execution Architecture

## 1. Existing application is extended in place

The existing Expo Router / React Native / TypeScript application, identity (`com.limbo.enigmax`), theme, navigation, modes, scope engine, local store and native runtime module are retained. The v0.4.0 changes add an Execution Console and a companion-side fixed execution adapter registry.

## 2. Execution path

```text
ENIGMA X UI (app/tools.tsx)
  ├─ user selects a registered action
  ├─ in-app scope + allowed-method + mode gate
  ├─ typed action confirmation
  ├─ companion token loaded from SecureStore
  └─ POST /v1/jobs
        ↓ authenticated HTTPS / loopback HTTP
ENIGMA Companion v0.4.0 (companion/server.mjs)
  ├─ constant-time bearer token comparison
  ├─ JSON request size / schema checks
  ├─ action registry + argument validation
  ├─ exact target allowlist for network scans
  ├─ APK realpath containment for APK analysis
  ├─ spawn(binary, args, shell:false)
  ├─ timeout / cancellation / concurrency / output caps
  └─ GET /v1/jobs/:id returns observed process result
        ↓
Nmap / Nuclei / JADX / APKTool / Metasploit binary on user's Termux/Kali host
```

## 3. Fixed actions

| Action ID | Fixed command profile | Required configuration |
| --- | --- | --- |
| `nmap_safe_scan` | `-sT -sV --version-light --top-ports 100 -n -T3 --max-retries 1 --host-timeout 180s --reason -oX - <host>` | Nmap on PATH; `ENIGMA_ALLOWED_TARGETS` exact host; app scope and allowed method |
| `nuclei_safe_scan` | `-tags tech,misconfig -severity info,low,medium -rl 3 -c 2 -timeout 5 -retries 0 -no-interactsh -disable-update-check -jsonl -silent -u <host>` | Nuclei on PATH; exact host allowlist; active app scope and allowed method |
| `apk_jadx` | `--no-res --no-imports --output-dir <generated-dir> <apk>` | JADX on PATH; configured `ENIGMA_APK_DIR`; path containment and 150 MB cap |
| `apk_apktool` | `d --force --output <generated-dir> <apk>` | APKTool on PATH; configured `ENIGMA_APK_DIR`; path containment and 150 MB cap |
| `metasploit_lab_status` | `-q -x "version; db_status; exit"` | msfconsole on PATH; `ENIGMA_LAB_MODE=1`; app LAB MODE + active lab scope |

No user-provided command string, arbitrary flags, template path, exploit module, payload path or shell command is accepted by the API. Metasploit is status inspection only.

## 4. Authorization boundaries

- Nmap/Nuclei require an active, valid app scope, a host/IP target in that scope and an allowed-method entry.
- URL/API scopes are rejected for host scanners because their path restrictions cannot be preserved by the fixed host-level profiles.
- The companion requires an exact host/IP entry in `ENIGMA_ALLOWED_TARGETS`. Subdomains are not implicitly accepted; CIDR/wildcards are rejected.
- APK operations are local static analysis, not network testing. Input file must resolve under `ENIGMA_APK_DIR`, be a regular `.apk`, and be no larger than 150 MB.
- Metasploit is only callable in LAB MODE with a fully valid active lab scope; the companion also requires `ENIGMA_LAB_MODE=1`.

## 5. Job API

Protocol version 2 endpoints:

- `GET /v1/health`
- `GET /v1/capabilities`
- `POST /v1/jobs`
- `GET /v1/jobs`
- `GET /v1/jobs/<hex-id>`
- `DELETE /v1/jobs/<hex-id>`

Every endpoint requires the bearer token. Request body is JSON and capped at 16 KiB. Process output is capped at 512 KiB. At most two jobs may be active per Companion process. Timeouts are action-specific. Job metadata/output are held in memory and cleared when the companion restarts; APK output files remain on disk.

## 6. Security controls and limitations

- The child-process runner uses `spawn()` with `shell: false` and a server-owned executable path.
- Arguments are constructed only from allowlisted action IDs and validated target/file values.
- The companion should run as an unprivileged user. It is not a full OS sandbox.
- The HTTP API has no CORS requirement for the native app; web preview should not be treated as the execution client.
- Loopback HTTP is allowed only for `127.0.0.1` / `localhost`; remote companion requires TLS and normal certificate validation.
- `ENIGMA_ALLOWED_TARGETS` is an operational allowlist, not legal proof of authorization. Users remain responsible for permission.
- Real binaries, real scans, APK decode quality, Termux permissions and physical Redmi K80 Pro behavior still require device validation.

## 7. Next releases

- v0.5.0: safe web security research, passive wireless capabilities, PCAP parsing, defensive threat intelligence.
- v0.6.0: approved automation, reviewed/sandboxed Python plugin architecture, opt-in AI explanation, PDF reports.
- v1.0.0: reproducible Android APK build, K80 Pro Root/No-Root validation, bug fixing and security review.
