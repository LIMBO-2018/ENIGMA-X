# ENIGMA X v0.6.0 — မြန်မာ Build Guide

## ၁။ လိုအပ်ချက်

- Node.js 22 LTS သို့မဟုတ် ကိုက်ညီသော Node.js version
- pnpm (packageManager field ကို စစ်ဆေးပါ)
- Python 3 (Python plugin feature သုံးမည်ဆိုလျှင်)
- Linux Companion host တွင် Python plugin ကို အမှန်တကယ် run မည်ဆိုလျှင် `bubblewrap` (`bwrap`) နှင့် `prlimit` လိုအပ်သည်။ မရှိလျှင် plugin ကို inspect လုပ်နိုင်သော်လည်း run မလုပ်နိုင်ပါ။

## ၂။ Install / စမ်းသပ်ရန်

```bash
pnpm install
pnpm test:companion
pnpm check
```

`pnpm test:companion` သည် Companion runner, HTTP API, Research Engines နှင့် Advanced Engines ကိုစစ်သည်။ Full `pnpm check` သည် dependency များ install အောင်မြင်မှသာ run လုပ်ပါ။

## ၃။ Companion ကို ပြင်ဆင်ရန်

Project ထဲက `.env.example` ကို `.env` အဖြစ်ကူးပြီး အောက်ပါတို့ကို သတ်မှတ်ပါ။

- `ENIGMA_COMPANION_TOKEN` — အားကောင်းပြီး မျှဝေမထားသော token
- `ENIGMA_EVIDENCE_DIR` — HAR / OpenAPI / PCAP / log ဖိုင်များကို သီးသန့်ထားမည့် directory
- `ENIGMA_REPORT_DIR` — PDF report ထုတ်မည့် directory
- `ENIGMA_PLUGIN_DIR` — review လုပ်မည့် plugin များအတွက် သီးသန့် directory
- `ENIGMA_TRUSTED_PLUGIN_SHA256` — ကိုယ်တိုင် source review လုပ်ပြီး trust လုပ်ထားသော plugin ၏ hash သာ ထည့်ရန်
- `ENIGMA_AI_API_URL`, `ENIGMA_AI_API_KEY`, `ENIGMA_AI_MODEL` — AI explanation လိုအပ်မှသာ Companion host ပေါ်တွင် configure လုပ်ရန်

AI API key ကို Android app ထဲမထည့်ပါနှင့်။ `EXPO_PUBLIC_` prefix မသုံးပါနှင့်။ AI လုပ်ဆောင်ချက်ကိုနှိပ်သောအခါ finding title၊ severity၊ redacted summary နဲ့ မေးခွန်းကိုသာ provider ထံ ပို့မည်။

## ၄။ Python Plugin ကို run လုပ်ခြင်း

Plugin folder တစ်ခုတွင် `manifest.json` နဲ့ `main.py` ပါရမည်။ Manifest မှာ `runtime: "python3"`, `network: false`, `permissions: ["offline:json-input"]` ကိုသာ လက်ခံသည်။ Source ကို စစ်ဆေးပြီးနောက် `main.py` SHA-256 ကို `ENIGMA_TRUSTED_PLUGIN_SHA256=plugin_id=<64-hex-hash>` ပုံစံဖြင့် သတ်မှတ်ပါ။ `bwrap`, `prlimit`, Python 3 မရှိလျှင် run ကို ပိတ်ထားမည်။

## ၅။ PDF အကန့်အသတ်

PDF ကို Companion စက်၏ `ENIGMA_REPORT_DIR` ထဲတွင်သာ ထုတ်ပေးသည်။ လက်ရှိ renderer သည် basic Latin font သာပါသောကြောင့် မြန်မာ Unicode စာလုံးများကို မှန်ကန်စွာ မဖော်ပြနိုင်သေးပါ။

## ၆။ Android build status

ဒီ release သည် Android APK အဖြစ် build ပြီးသားဟု မဆိုလိုပါ။ Kotlin/Gradle build အတွက် Android SDK နဲ့ dependency install ပြီးနောက် v1.0.0 device-validation build flow ကို အသုံးပြုပါ။
