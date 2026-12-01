# ENIGMA X v1.1.0 — Build & Companion Guide (မြန်မာ)

ဒီ release က မူရင်း ENIGMA X project ကိုပဲ ဆက်လက် upgrade လုပ်ထားတာဖြစ်တယ်။ Source ZIP ထဲမှာ `node_modules` နဲ့ APK မပါဘူး။ ဒီ Guide ထဲက command တွေကို project folder ထဲမှာ run ပါ။

## 1. Fujitsu Windows မှာ လိုအပ်တာ

- Node.js 22.x
- Corepack ပါဝင်တဲ့ Node install သို့မဟုတ် pnpm 9.12.0
- Java JDK 17
- Android Studio နှင့် Android SDK Platform 36 / Build Tools 36 / Platform Tools
- ဖုန်းပေါ် install စမ်းဖို့ USB debugging

PowerShell မှာ စစ်ပါ—

```powershell
node --version
corepack --version
java -version
pnpm --version
```

JDK 17 ကို အသုံးပြုထားကြောင်း သေချာစစ်ပါ။ ဒီ source အတွက် အရင် v1.0.0 build guide ထဲက Android SDK path setup ကိုလည်း အသုံးပြုနိုင်တယ်။

## 2. Dependency နဲ့ source tests

```powershell
corepack enable
corepack prepare pnpm@9.12.0 --activate
pnpm install
pnpm check
pnpm test
pnpm test:companion
pnpm android:doctor
```

Test အားလုံးအောင်မှ Android build ကို ဆက်လုပ်ပါ။ Companion test သည် Nmap/Metasploit real binary မလိုဘဲ test stub နဲ့ isolated test လုပ်တယ်။

## 3. Android Debug APK

```powershell
pnpm android:build:debug
```

အောင်မြင်ပါက ပုံမှန် output—

```text
android/app/build/outputs/apk/debug/app-debug.apk
```

ဒီ source ပြင်ဆင်မှုအတွင်း APK ကို compile လုပ်ပြီးသား မဟုတ်ပါ။ Build command အောင်မြင်မှသာ APK ရရှိမယ်။

## 4. Termux Companion (ဖုန်းပေါ် No-Root)

Termux မှာ Node.js ထည့်ပါ—

```sh
pkg update
pkg install nodejs openssl -y
mkdir -p ~/enigma-companion ~/enigma-evidence ~/enigma-apks ~/enigma-reports ~/enigma-output
```

Source ZIP ထဲက `companion/` folder contents ကို `~/enigma-companion/` ထဲကူးပါ။ ပြီးရင်—

```sh
cd ~/enigma-companion
export ENIGMA_ALLOWED_TARGETS='your-authorized-domain.example,192.0.2.10'
export ENIGMA_EVIDENCE_DIR="$HOME/enigma-evidence"
export ENIGMA_APK_DIR="$HOME/enigma-apks"
export ENIGMA_OUTPUT_DIR="$HOME/enigma-output"
export ENIGMA_REPORT_DIR="$HOME/enigma-reports"
unset ENIGMA_LAB_MODE
node server.mjs
```

`ENIGMA_ALLOWED_TARGETS` ထဲမှာ ကိုယ်ပိုင်/စာဖြင့်ခွင့်ပြုထားတဲ့ exact host တွေကိုသာ ထည့်ပါ။ Wildcard နဲ့ CIDR မထည့်ပါနှင့်။ Termux မှာ ပုံမှန် No-Root UID ဖြစ်တဲ့အတွက် Nmap OS fingerprint အလုပ်မလုပ်နိုင်ပါ။ အခြား fixed TCP connect scan များလည်း tool/permission ပံ့ပိုးမှုလိုအပ်တယ်။

Companion က random bearer token တစ်ခု ပြမယ်။ အဲဒီ token ကို app ရဲ့ **Settings → Native Runtime & Companion** မှာ ထည့်ပါ။ Same-phone Termux အတွက် URL က `http://127.0.0.1:8765` ဖြစ်တယ်။

## 5. Kali / Linux Companion

လိုအပ်တဲ့ tool တွေကို ကိုယ့် distro ရဲ့ trusted package source ကနေ သီးခြား install လုပ်ပြီး စစ်ပါ—

```sh
command -v nmap nuclei msfconsole jadx apktool searchsploit tshark
```

Environment ကို အောက်ပါအတိုင်း သတ်မှတ်ပါ—

```sh
export ENIGMA_ALLOWED_TARGETS='lab.example.org,192.0.2.20'
export ENIGMA_EVIDENCE_DIR="$HOME/enigma-evidence"
export ENIGMA_APK_DIR="$HOME/enigma-apks"
export ENIGMA_OUTPUT_DIR="$HOME/enigma-output"
export ENIGMA_REPORT_DIR="$HOME/enigma-reports"
export ENIGMA_NVD_API_KEY='OPTIONAL_NVD_KEY'
# Isolated lab host only; do not enable on production systems.
export ENIGMA_LAB_MODE=1
node companion/server.mjs
```

`NVD_API_KEY` မရှိလည်း public API mode နဲ့ lookup လုပ်နိုင်တယ်။ SearchSploit က local Exploit-DB database ကိုအသုံးပြုတယ်။ PCAPNG အတွက် `tshark` လိုတယ်။ Tool ရှိတယ်ဆိုတာ version/permission အားလုံးမှန်တယ်လို့ မဆိုလိုဘူး။

## 6. v1.1.0 Research လုပ်ဆောင်ချက်များ

- Subdomain CT lookup / DNS intelligence / CVE lookup / Exploit-DB reference ကို Research Engines ထဲကနေ အသုံးပြုနိုင်တယ်။ Domain lookup အတွက် app scope နဲ့ Companion exact-host allowlist နှစ်ခုလုံးလိုတယ်။
- Nmap XML, decoded Android Manifest XML, PCAP/PCAPNG, HAR/OpenAPI, logs နဲ့ payload file တို့ကို `ENIGMA_EVIDENCE_DIR` ထဲမှာထားပါ။ JADX source output ကို `ENIGMA_OUTPUT_DIR` ထဲမှာထားပါ။
- Payload analysis၊ manifest review နဲ့ JADX behavior review တို့က static analysis သာဖြစ်ပြီး file/APK ကို run မလုပ်ဘူး။
- Advanced Systems ထဲမှာ custom workflow JSON ကို 1–8 steps ထည့်နိုင်တယ်။ Allowed actions တွေဟာ registered read-only evidence analyzers ပဲဖြစ်တယ်။ Shell command၊ network scan၊ exploit action မထည့်နိုင်ဘူး။
- OS fingerprint အတွက် Companion process ကို UID 0 နဲ့ run ရမယ်။ Root heuristic UI တစ်ခုတည်းနဲ့ မလုံလောက်ဘူး။ Termux No-Root မှာ ဒီအချက်ကို မျှော်လင့်မထားပါနှင့်။

## 7. မပြီးသေးတဲ့ အရေးကြီးအပိုင်းများ

SQLi/XSS/SSRF/IDOR/Directory Traversal active testing၊ Wi-Fi monitor mode၊ NFC/USB control၊ dynamic malware sandbox၊ interactive Metasploit session၊ Burmese Unicode PDF font embedding၊ production signing နဲ့ Redmi K80 Pro physical validation တို့ မပြီးသေးပါ။ UI ရှိတာနဲ့ feature အပြည့်အဝအလုပ်လုပ်တယ်လို့ မဆိုလိုပါဘူး။
