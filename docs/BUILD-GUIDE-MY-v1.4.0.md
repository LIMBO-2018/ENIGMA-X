# ENIGMA X v1.4.0 — Build Guide (မြန်မာ)

## လိုအပ်ချက်

- Node.js 22.x
- pnpm 9.12.0
- Java JDK 17
- Android Studio / Android SDK Platform 36 / Build Tools 36
- USB debugging ဖွင့်ထားသော Android ဖုန်း (device test အတွက်)

## Source စစ်ဆေးရန်

```powershell
corepack enable
corepack prepare pnpm@9.12.0 --activate
pnpm install
pnpm test:companion
pnpm check
pnpm test
pnpm android:doctor
```

## Debug APK ထုတ်ရန်

```powershell
pnpm android:build:debug
```

အောင်မြင်ပါက `android/app/build/outputs/apk/debug/app-debug.apk` ထွက်ရမည်။ Script သည် Expo prebuild နှင့် Gradle `assembleDebug` ကို run လုပ်သည်။

## ထည့်သွင်းပြီး စမ်းသပ်ရန်

- `docs/DEVICE-VALIDATION-REDMI-K80-PRO-v1.4.0.md` checklist ကို ဖြည့်ပါ။
- Companion ကို Termux သို့မဟုတ် သီးခြား user-owned Linux/Kali host ပေါ်တွင် run လုပ်ပါ။
- `ENIGMA_ALLOWED_TARGETS` ထဲတွင် ကိုယ်ပိုင်/ခွင့်ပြုထားသော host များကိုသာ ထည့်ပါ။
- Nmap top-1000 ကို host တစ်ခုတည်းပေါ်မှာ explicit confirmation နဲ့သာ စမ်းပါ။
- Nuclei JSONL သည် imported evidence ကို review လုပ်ခြင်းသာဖြစ်ပြီး finding ကို manual validation လုပ်ပါ။

## အရေးကြီး

ဒီ source candidate ကို Android APK အဖြစ် ဒီ build environment မှာ compile မလုပ်ထားပါ။ JDK 17/SDK 36 ပြင်ဆင်ပြီး build လုပ်ပါ။ CI/APK build အောင်မြင်ခြင်းတစ်ခုတည်းက Redmi K80 Pro physical validation မဟုတ်ပါ။
