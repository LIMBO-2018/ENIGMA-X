# ENIGMA X — Implementation Plan

## Scope

Build a stable, phone-first Expo/React Native/TypeScript application that presents ENIGMA X as a professional cybersecurity research command center. The first release prioritizes working local behaviors and truthful capability reporting over pretending that Android can run root-only or Linux-native tooling. It includes persistent local assessment state, operating modes, authorization scope, audit history, APK/file analysis entry points, module status, and report history UI.

External tools such as Nmap, Nuclei, Metasploit, JADX, APKTool and Linux/Termux remain explicit integration contracts with `EXTERNAL INTEGRATION`, `READY TO CONFIGURE`, `LIMITED`, or `PLANNED` states until a verified backend is configured. No fabricated scan results, progress, vulnerability counts, or third-party intelligence are shown.

## Architecture

- `app/(tabs)/` contains the primary mobile destinations: Dashboard, Arsenal, Intelligence, Reports, and Settings.
- `components/` contains reusable cybersecurity UI primitives: status pills, metric tiles, module cards, section headers, scope banner, and bottom navigation styling.
- `lib/enigma/` contains typed domain models, capability detection, local persistence, status metadata, and safe validation helpers.
- `app` route screens use local React state plus AsyncStorage-backed persistence for the active mode, selected scope, and audit events. This is the Expo-compatible local persistence layer for the starter; native-only Room/DataStore/WorkManager integrations are documented as future native build work rather than simulated.
- External execution is represented through adapter-style metadata and connection/configuration surfaces, not direct shell execution from UI code.

## Experience design

### Candidate movements

- **Cybersecurity command slate** (0.04): dense, technical, high-contrast operations console.
- **Emerald observatory** (0.07): calm, precise, data-first research workstation.
- **Monochrome field notebook** (0.02): minimal, evidence-led investigation tool.

Chosen: **Emerald observatory**.

- **Design Movement:** A restrained SOC observatory: dark graphite surfaces, emerald signal lights, cyan data accents, and small uppercase telemetry labels.
- **Core Principles:** evidence before decoration; status is always explicit; one-handed scanning; progressive disclosure for advanced modules.
- **Color Philosophy:** near-black blue graphite keeps long sessions comfortable; emerald marks trusted/local state; cyan indicates inspectable metadata; amber/red are reserved for attention and risk.
- **Layout Paradigm:** a vertical command feed with a persistent mode/scope rail, compact metric strips, and horizontal module lanes rather than a centered dashboard grid.
- **Signature Elements:** a thin emerald “signal rail”, square E mark, and terminal-style status labels with readable spacing.
- **Interaction Philosophy:** every tappable control changes real local state or opens a real configuration/empty state; actions say what they can and cannot do.
- **Animation:** short opacity/translate transitions only for screen entry and state changes; no looping terminal effects or fake progress.
- **Typography System:** system sans for readability with tight uppercase labels, monospaced treatment for identifiers and statuses.
- **Brand Essence:** an honest, mobile-first research workbench for authorized defenders and analysts; precise, grounded, extensible.
- **Brand Voice:** direct and evidence-led. Example lines: “Scope first. Then observe.” and “Backend not connected — nothing is being simulated.”
- **Wordmark & Logo:** white geometric E on a black square, paired with a compact ENIGMA X wordmark.
- **Signature Brand Color:** `#9DFF4A` signal emerald.

## Core screens

1. **Dashboard:** app identity, current mode, active scope state, device/runtime facts, real record counters, recent audit events, active integration statuses, and quick links.
2. **Arsenal:** all major research areas grouped into Recon, Web, Android, Wireless, Lab, and Defensive modules; every card includes an honest status and dependency note.
3. **Operating Modes:** seven mode selector cards with purpose, enabled workspace summary, and persistent active-mode selection.
4. **Threat Intelligence:** IOC intake/normalization, DNS/IP reputation provider status, incident workflow entry, and source/retrieval disclosure.
5. **Reports:** empty/history states driven by locally stored records; export is surfaced as available only when a real report record exists.
6. **Settings:** authorization scope editor, audit log, local data reset, theme/appearance, and integration configuration guidance.

## Material and runtime constraints

- Keep the fixed Expo Mobile starter and existing server/API scaffolding.
- Use React Native components with NativeWind only where reliable; use `StyleSheet` for Pressable containers as required by the starter.
- Maintain portrait, one-handed layouts and the fixed ports 8081/3000.
- Use a square black-and-white E logo in all required image slots.
- Keep the app usable offline; no API key is required for the first release.

## Validation and delivery workflow

- Register/keep TypeScript post-edit diagnostics.
- Implement the screens and local state.
- Run `pnpm check`, `pnpm test`, and `pnpm db:push` where the generated starter schema permits it.
- Declare API and Metro with `webdev.config` and verify both listeners.
- Inspect the app with mobile-sized Preview screenshots and fix layout/diagnostic issues.
- Commit the source and documentation to the canonical Webdev remote for recovery.

## Known limitations to disclose in-app and in README

Android native APK parsing, Room/DataStore/WorkManager, Bluetooth/Wi-Fi/NFC/USB hardware inspection, and external command execution require native modules or verified companion backends not present in the fixed Expo starter. The UI exposes configuration/status surfaces for these capabilities and never claims they are active. Native build artifacts are not claimed until a Dashboard build actually completes.
