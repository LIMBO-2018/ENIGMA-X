# ENIGMA X v1.5.0 — Build Guide (မြန်မာ)

## Toolchain

- Node.js 22.x
- pnpm 9.12.0
- JDK 17
- Android SDK Platform 36 / Build Tools 36

## Install and validate

```powershell
corepack enable
corepack prepare pnpm@9.12.0 --activate
pnpm install
pnpm test:companion
pnpm check
pnpm test
pnpm android:doctor
```

## Build Debug APK

```powershell
pnpm android:build:debug
```

APK output: `android/app/build/outputs/apk/debug/app-debug.apk`။ Version `1.5.0`၊ Android versionCode `6` ဖြစ်ရမယ်။

## Companion tools

PCAPNG အတွက် tshark ကို Companion host ပေါ်မှာ install လုပ်ပြီး `ENIGMA_EVIDENCE_DIR` အတွင်း evidence file ထားပါ။ PCAPNG analysis မှာ TLS SNI ပါနိုင်တာကြောင့် အခြားသူထံ report မပေးခင် hostname များကို စစ်ဆေးပါ။

OpenAPI JSON ကို user-provided evidence အဖြစ် import လုပ်ပြီး `openapi-review` ကို run လုပ်ပါ။ ဒီ analyzer က API server ကို request မပို့ပါ။

## Device validation

`docs/DEVICE-VALIDATION-REDMI-K80-PRO-v1.5.0.md` ကို ဖြည့်ပါ။ ဒီ archive က APK compile လုပ်ပြီးသား မဟုတ်ပါ။
