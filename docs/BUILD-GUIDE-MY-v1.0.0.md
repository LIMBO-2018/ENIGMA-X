# ENIGMA X v1.0.0 — Android Build Guide (မြန်မာ)

ဒီ release မှာ Android build လုပ်နိုင်ဖို့ EAS profile၊ GitHub Actions workflow နဲ့ local build script ထည့်ထားတယ်။ Android APK ကို ဒီ source ပြင်ဆင်တဲ့ environment မှာ compile မလုပ်ရသေးပါ။

## A. Fujitsu Windows laptop ပေါ်မှာ လိုအပ်ချက်

- Node.js 22
- pnpm 9.12.0 (Corepack သို့မဟုတ် pnpm install)
- Java JDK 17
- Android Studio / Android SDK Platform 36 / Build Tools 36
- USB debugging ဖွင့်ထားတဲ့ Android phone (device testing အတွက်)

Android SDK ပတ်ဝန်းကျင် variable များကို Android Studio ထည့်သွင်းထားတဲ့နေရာနဲ့ညီအောင် configure လုပ်ပါ။ Windows မှာ ပုံမှန်အားဖြင့် `ANDROID_HOME` သို့မဟုတ် `ANDROID_SDK_ROOT` သတ်မှတ်ပြီး `platform-tools` နဲ့ `cmdline-tools` ကို PATH ထဲထည့်ပါ။

## B. Source ထဲက dependency install

```powershell
corepack enable
pnpm install
pnpm test:companion
pnpm check
pnpm test
```

အရင်ဆုံး test တွေ အောင်မြင်မှ Android build ဆက်လုပ်ပါ။

## C. Debug APK ထုတ်ရန်

```powershell
pnpm android:build:debug
```

Script က Expo prebuild လုပ်ပြီး Gradle `assembleDebug` ကို ခေါ်မယ်။ အောင်မြင်ပါက ဖိုင်ရှိရမည့်နေရာက—

```text
android/app/build/outputs/apk/debug/app-debug.apk
```

Debug APK သည် local test အတွက်ဖြစ်ပြီး Play Store production release မဟုတ်ပါ။

## D. Release APK build

```powershell
pnpm android:build:release
```

Gradle release output သည် signing config မရှိပါက unsigned APK ဖြစ်နိုင်တယ်—

```text
android/app/build/outputs/apk/release/app-release-unsigned.apk
```

Production အတွက် keystore ကို source ထဲမထည့်ဘဲ လုံခြုံစွာ ထိန်းသိမ်းပါ။

## E. EAS Build နဲ့ signed preview APK

Expo account နဲ့ EAS CLI လိုအပ်တယ်။ `EXPO_TOKEN` ကို environment/CI secret အဖြစ်ထားပြီး source ထဲမထည့်ပါနှင့်။

```powershell
npx eas-cli@latest build --platform android --profile preview
```

Production AAB:

```powershell
npx eas-cli@latest build --platform android --profile production
```

## F. GitHub Actions build

`v1.*` tag ကို push လုပ်ခြင်း သို့မဟုတ် GitHub Actions မှ `ENIGMA X Android build` workflow ကို manual run လုပ်ခြင်းဖြင့် CI build စတင်နိုင်တယ်။ Artifact မှာ Debug APK နဲ့ unsigned Release APK နှစ်မျိုး ပါမယ်။ CI build အောင်မြင်ခြင်းတစ်ခုတည်းက Redmi K80 Pro မှာ အလုပ်လုပ်ကြောင်း သက်သေမဟုတ်ပါ။

## G. Redmi K80 Pro စမ်းသပ်ခြင်း

`docs/DEVICE-VALIDATION-REDMI-K80-PRO.md` checklist ကို တစ်ချက်ချင်းဖြည့်ပါ။ Android / HyperOS version၊ model code၊ APK SHA-256၊ permission prompts၊ BLE scan၊ Companion loopback၊ storage၊ offline operation၊ battery/thermal နဲ့ crash results မှတ်တမ်းတင်ပါ။ Root detection က heuristic သာဖြစ်ပြီး usable root proof မဟုတ်ပါ။

## H. Release မကြေညာမီ

`docs/SECURITY-REVIEW-v1.0.0.md` ကို စစ်ပြီး critical/high finding မကျန်စေပါနှင့်။ APK checksum၊ signing info၊ build logs၊ test result နဲ့ device checklist ကို release မှတ်တမ်းမှာ ထည့်ပါ။ လက်ရှိ source archive ကို physical-device validated build လို့ မကြေညာရပါ။

### Build environment စစ်ဆေးရန်

```powershell
pnpm android:doctor
```

ဒီ command က Java 17၊ pnpm 9.12.0 နဲ့ Android SDK Platform/Build Tools/ADB တို့ရှိ/မရှိ စစ်ပေးတယ်။ ဒီ preflight က APK compile လုပ်တာမဟုတ်ပါ။
