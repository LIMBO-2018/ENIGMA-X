# ENIGMA X v0.3.0 — Native Foundation

This is an in-place upgrade of the existing v0.2.0 source. The app identity, Expo Router screens, module registry, scope engine, local audit store, and existing workflows remain in place.

## 1. Runtime layers

```text
ENIGMA X (Expo React Native)
  ├─ Existing scope / jobs / IOC / reports
  ├─ Native Runtime Manager
  │    └─ Expo local module: modules/enigma-runtime
  │         └─ Android PackageManager / Build / permission APIs
  └─ Optional Companion Client
       └─ HTTPS remote or localhost HTTP
            └─ Termux / Linux / Kali companion/server.mjs
                 ├─ GET /v1/health
                 └─ GET /v1/capabilities
```

Expo Autolinking discovers local Expo modules under `modules/` by default. The project sets `expo.autolinking.nativeModulesDir` explicitly. See the official Expo references at https://docs.expo.dev/more/create-expo-module/ and https://docs.expo.dev/modules/autolinking/.

## 2. Native Android runtime module

`modules/enigma-runtime` is an Android-only Expo local module. `EnigmaRuntime.getRuntimeSnapshot()` returns:

- Android manufacturer/model/release/API level/supported ABIs.
- Hardware feature declarations for Bluetooth LE, NFC, and USB host.
- Current grant state for Bluetooth scan/connect and legacy fine-location permissions.
- A best-effort root-indicator result.

The bridge is read-only. It does not invoke `su`, shell commands, package managers, network scanners, radio control, or payloads. Root detection checks a fixed set of filesystem indicator paths only. `POSSIBLE` is not proof of accessible root; `NOT_DETECTED` is not proof that the device is unrooted. The screen intentionally keeps those qualifications visible.

The native module declares Android Bluetooth permission names for future opt-in flows but v0.3.0 does not launch runtime permission prompts. The displayed permission state can therefore be `NOT_GRANTED`; this is not an app crash or proof of unsupported hardware.

## 3. Companion protocol

The companion is optional and runs under the user's own Termux/Linux account. It has only two authenticated GET endpoints in this release:

- `GET /v1/health`
- `GET /v1/capabilities`

Authentication uses a Bearer token of at least 32 characters. The app stores the URL/token through `expo-secure-store`. Responses are size-limited, schema-checked, and time-limited. The app does not store the token in AsyncStorage or app audit entries.

The server binds to `127.0.0.1` by default and generates a random temporary token if `ENIGMA_COMPANION_TOKEN` is unset. Tool detection searches a fixed allowlist on `PATH` and reports paths; it does not start any binary. The protocol explicitly reports `execution: DISCOVERY_ONLY`.

For a non-loopback address, the server refuses to start without a TLS key and certificate. The app requires HTTPS for every remote host and does not bypass certificate validation. Do not expose the companion to the public internet; use firewall restrictions and a private VPN/network.

The Android network-security config allows cleartext only for `127.0.0.1` and `localhost`; the base config blocks cleartext. This is used for same-device Termux access, not LAN HTTP.

## 4. Build requirement

Because a local native module is present, Expo Go is insufficient. Generate native Android files and build a development client after installing dependencies:

```bash
pnpm install
pnpm check
pnpm test
npx expo prebuild --platform android
npx expo run:android
```

This repository snapshot does not include `node_modules`, a generated `android/` project, Android SDK artifacts, or an APK. The native Kotlin code has not been compiled on a real Android SDK in this environment. Build and Redmi K80 Pro validation remain required before considering the bridge operational on-device.

## 5. v0.3.0 limitations

- Native bridge: code and Expo autolinking scaffold are added; build/install/device validation is pending.
- Root: filesystem-indicator heuristic only, no privileged operation.
- Bluetooth/NFC/USB: hardware feature and permission-state discovery only; no scanner/control interface.
- Companion: authenticated discovery only; no shell, job, Nmap, Metasploit, Nuclei, JADX, APKTool or Python execution endpoint.
- Companion tool-presence results prove only that a path was found on `PATH`, not that a tool is configured or safe to run.
- Existing ENIGMA jobs remain local request records; this release does not turn them into remote execution jobs.
