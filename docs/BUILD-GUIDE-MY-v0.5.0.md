# ENIGMA X v0.5.0 — မြန်မာ Build Guide

## ၁။ v0.4.0 အစားထိုးအသုံးပြုခြင်း

1. v0.5.0 ZIP ကို extract လုပ်ပါ။
2. Project folder ထဲမှာ `pnpm install` လုပ်ပါ။
3. `pnpm test:companion` နဲ့ companion tests ကို run ပါ။
4. `pnpm check` နဲ့ app type-check ကို run ပါ။

ဒီ release မှာ Companion protocol v3 ဖြစ်တာကြောင့် Termux/Kali မှာ v0.5.0 ရဲ့ `companion/` folder ကို ကူးထည့်ပြီး server ကို ပြန်စရပါမယ်။

## ၂။ Termux Companion ပြင်ဆင်ခြင်း

```bash
pkg update
pkg install nodejs openssl -y
mkdir -p ~/enigma-companion ~/enigma-evidence ~/enigma-apks ~/enigma-reports
```

ZIP ထဲက `companion/` folder ရဲ့ contents ကို `~/enigma-companion/` ထဲ ကူးပါ။ ပြီးရင်—

```bash
cd ~/enigma-companion
export ENIGMA_ALLOWED_TARGETS='192.168.10.20,lab.example.test'
export ENIGMA_APK_DIR="$HOME/enigma-apks"
export ENIGMA_EVIDENCE_DIR="$HOME/enigma-evidence"
export ENIGMA_REPORT_DIR="$HOME/enigma-reports"
unset ENIGMA_LAB_MODE
node server.mjs
```

`ENIGMA_ALLOWED_TARGETS` ထဲမှာ ကိုယ်ပိုင်/ခွင့်ပြုချက်ရှိတဲ့ exact host တွေကိုပဲ ထည့်ပါ။ wildcard သို့မဟုတ် CIDR မထည့်ပါနဲ့။ App ထဲက Settings → Native Runtime & Companion မှာ `http://127.0.0.1:8765` နဲ့ terminal မှာပြတဲ့ bearer token ကို ထည့်ပါ။

## ၃။ Evidence folder အသုံးပြုခြင်း

- HAR review အတွက် `.har` file ကို `~/enigma-evidence/` ထဲ ထည့်ပါ။
- OpenAPI review အတွက် `.json` specification ကို ထည့်ပါ။
- PCAP analysis အတွက် classic `.pcap` သို့မဟုတ် `.cap` file ကို ထည့်ပါ။ PCAPNG ကို မထောက်ပံ့သေးပါ။
- Log correlation အတွက် `.log` သို့မဟုတ် `.txt` file ကို ထည့်ပါ။

App → Arsenal → Research Engines ထဲမှာ evidence folder အောက်က relative path ကို ရိုက်ပါ။ ဥပမာ `captures/lab.pcap`။ Raw evidence ကို မပို့ခင် password, token, cookie နဲ့ ကိုယ်ရေးကိုယ်တာအချက်အလက်တွေကို redacted လုပ်ပါ။

## ၄။ BLE Observation

Android development build ကို အသုံးပြုပါ။ Expo Go မှာ custom native module မပါပါ။ Research Engines → BLE Observation ကို ကိုယ်တိုင်နှိပ်မှ Android Bluetooth permissions မေးပါမယ်။ ၈ စက္ကန့်လောက် advertisement metadata ကိုသာ ဖတ်တယ်။ Device နဲ့ pair/connect မလုပ်ပါဘူး။ Device name နဲ့ raw MAC address မပြဘူး။

Kotlin/native build ကို မစမ်းရသေးသေးတဲ့ source handoff ဖြစ်နေပါက BLE button ကို အလုပ်လုပ်ကြောင်း အာမခံမထားပါ။ APK rebuild မလုပ်ရသေးဘူးဆိုရင် Native module မတွေ့ကြောင်း error ပြနိုင်ပါတယ်။

## ၅။ Optional IP Reputation

AbuseIPDB API key ရှိသူသာ Companion host မှာ configure လုပ်ပါ။

```bash
export ENIGMA_ABUSEIPDB_API_KEY='YOUR_PRIVATE_KEY'
```

API key ကို app code, `EXPO_PUBLIC_*`, screenshot, GitHub repo သို့မဟုတ် chat ထဲ မထည့်ပါနဲ့။ Private/loopback/reserved IP များကို provider ဆီ မပို့ပါ။ API အသုံးပြုမှုအတွက် provider ရဲ့ plan/rate limit တွေ သက်ဆိုင်နိုင်ပါတယ်။

## ၆။ Test နှင့် ကန့်သတ်ချက်

```bash
pnpm test:companion
```

ဒီ test တွေက HAR/OpenAPI/PCAP/log engine logic နဲ့ Companion API ကို local fixtures ဖြင့် စစ်တာပါ။ Real BLE hardware scan, native Kotlin build, full Expo type-check နဲ့ Redmi K80 Pro device test ကို သီးခြားလုပ်ဖို့ လိုပါသေးတယ်။
