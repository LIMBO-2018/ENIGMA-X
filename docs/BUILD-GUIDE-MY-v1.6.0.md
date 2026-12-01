# ENIGMA X v1.6.0 — Build Guide (မြန်မာ)

## 1. Fujitsu Windows laptop လိုအပ်ချက်

- Node.js 22.x
- pnpm 9.12.0
- Java JDK 17
- Android Studio / Android SDK Platform 36 / Build Tools 36
- USB debugging ဖွင့်ထားသော Redmi K80 Pro (device validation အတွက်)

## 2. Source ဖြည်ပြီး စစ်ဆေးရန်

```powershell
corepack enable
corepack prepare pnpm@9.12.0 --activate
pnpm install
pnpm test:companion
pnpm audit:release
pnpm check
pnpm test
pnpm android:doctor
```

`pnpm audit:release` သည် version, package ID, 14 module, 7 mode နဲ့ 48 capability registry entries ကို စစ်သည်။ APK build မလုပ်ပေးပါ။

## 3. Debug APK ထုတ်ရန်

```powershell
pnpm android:build:debug
```

အောင်မြင်လျှင်—

```text
android/app/build/outputs/apk/debug/app-debug.apk
android/app/build/outputs/apk/debug/app-debug.apk.sha256
```

APK version `1.6.0`၊ Android versionCode `7` ဖြစ်ရမည်။ Checksum sidecar ကို archive သို့မဟုတ် share မလုပ်မီ APK နဲ့ကိုက်ညီကြောင်း စစ်ပါ။

## 4. Signed JSON report

1. ENIGMA X → Settings / Native Runtime မှ Companion ချိတ်ပါ။
2. Companion host ပေါ်မှာ `ENIGMA_EVIDENCE_DIR` သတ်မှတ်ပါ။ လိုအပ်လျှင် `ENIGMA_EVIDENCE_KEY_DIR` ကို သီးခြား protected directory အဖြစ် သတ်မှတ်ပါ။
3. Reports screen မှ **SIGN & SHARE JSON** ကိုနှိပ်ပါ။
4. Share မလုပ်မီ payload ထဲရှိ hostname၊ IOC၊ authorization reference နဲ့ audit history ကို စစ်ပါ။
5. Public-key fingerprint ကို report ထဲကနေ သီးခြား trusted location တစ်ခုမှာ သိမ်းပါ။

`signedAt` သည် Companion host clock ဖြစ်ပြီး independent timestamp မဟုတ်ပါ။ Independent time evidence အတွက် RFC 3161 TSA ကို သီးခြား configure လုပ်ပြီး evidence-chain timestamp verify လုပ်ပါ။

## 5. Device validation

`docs/DEVICE-VALIDATION-REDMI-K80-PRO-v1.6.0.md` ကို အချက်တိုင်း စမ်းပြီး ဖြည့်ပါ။ Native module ပြောင်းထားသော build ကို Expo Go နဲ့မစမ်းပါနှင့်; native Debug APK ကို install လုပ်ပါ။

## 6. အရေးကြီး

ဒီ source archive ကို ဒီ environment မှာ Android APK အဖြစ် compile မလုပ်ထားပါ။ CI/APK build success တစ်ခုတည်းက ဖုန်းပေါ် hardware validation အောင်မြင်ကြောင်း မဆိုလိုပါ။
