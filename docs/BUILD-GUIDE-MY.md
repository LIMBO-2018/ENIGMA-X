# ENIGMA X v0.2.0 — Build Guide (မြန်မာ)

ဒီ source ဟာ ရှိပြီးသား ENIGMA X v0.1.0 ကို upgrade လုပ်ထားတာဖြစ်တယ်။ Project အသစ်မဟုတ်ပါ။ ZIP ကို extract လုပ်ပြီး project root folder ထဲကနေ command တွေ run ပါ။

## လိုအပ်ချက်

- Node.js 22.x
- pnpm 9.12.0
- Internet connection (package များကို ပထမဆုံး download လုပ်ရန်)
- Android build အတွက် Expo Development Build/EAS သို့မဟုတ် Android SDK + Java setup

## ၁။ Project ပြင်ဆင်ခြင်း

Windows PowerShell သို့မဟုတ် Kali WSL2 Terminal မှာ project folder ထဲဝင်ပါ။

```bash
node --version
corepack enable
corepack prepare pnpm@9.12.0 --activate
pnpm --version
```

Node version သည် `v22.x` ဖြစ်ကြောင်း၊ pnpm version သည် `9.12.0` ဖြစ်ကြောင်း စစ်ပါ။

## ၂။ Dependencies ထည့်ခြင်း

```bash
pnpm install
```

ပထမဆုံး install လုပ်ချိန်မှာ package registry ကို ချိတ်ဆက်နိုင်ဖို့ internet လိုတယ်။ `EAI_AGAIN` သို့မဟုတ် `ENETUNREACH` ရရင် dependency များ မပြည့်သေးတာဖြစ်နိုင်တယ်။ အဲဒီအခြေအနေမှာ build မအောင်မြင်တာကို source-code error လို့ တန်းမသတ်မှတ်ပါနဲ့။

## ၃။ စစ်ဆေးခြင်း

```bash
pnpm check
pnpm test
```

ဒီ source handoff အချိန်မှာ full project dependency install မလုပ်နိုင်သေးတဲ့အတွက် full `pnpm check`, Vitest suite, Expo build နဲ့ Android APK build ကို အောင်မြင်တယ်လို့ မကြေညာထားပါ။

## ၄။ Expo preview စတင်ခြင်း

```bash
pnpm exec expo start
```

QR code ပြလာလျှင် သင့် development setup နဲ့ကိုက်ညီတဲ့ Expo client ကို အသုံးပြုပါ။ Native module အသစ်တွေ ထည့်တဲ့အခါ Expo Go တစ်ခုတည်းနဲ့ မလုံလောက်နိုင်ပါ။ ENIGMA native bridge ချိတ်တဲ့အဆင့်ရောက်မှ Development Build လိုအပ်မယ်။

## ၅။ အရေးကြီးတဲ့ ကန့်သတ်ချက်

ဒီ v0.2.0 source မှာ Capability Matrix, Root/No-Root runtime disclosure, Offline Password Audit နဲ့ JSON share ပါဝင်တယ်။ Nmap, Metasploit, Nuclei, JADX, APKTool, PCAP parser, Wi-Fi monitor mode, Bluetooth/NFC/USB native control, PDF renderer နဲ့ external AI/threat-intelligence providers တွေကို အမှန်တကယ် run လို့ရပြီလို့ မဆိုလိုဘူး။ အဲဒီအပိုင်းတွေကို app က `EXTERNAL INTEGRATION`, `LIMITED`, သို့မဟုတ် `PLANNED` လို့ ပြထားတယ်။

Root access ကို device model သို့မဟုတ် user setting ကိုကြည့်ပြီး မခန့်မှန်းဘူး။ Native `EnigmaRuntime` bridge က စစ်ဆေးပြီး report မလုပ်သေးသရွေ့ `NOT VERIFIED` ပဲ ဖြစ်နေမယ်။
