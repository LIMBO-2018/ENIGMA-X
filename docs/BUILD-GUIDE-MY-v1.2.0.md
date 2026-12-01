# ENIGMA X v1.2.0 — Build & Companion Guide (မြန်မာ)

ဒီ version က ရှိပြီးသား ENIGMA X source ကိုပဲ upgrade လုပ်ထားတာဖြစ်တယ်။ Project အသစ်မဟုတ်ဘူး။ Source ZIP ထဲမှာ `node_modules` နဲ့ APK မပါဘူး။

## 1. Fujitsu Windows laptop ပေါ်မှာ လိုအပ်တာ

- Node.js 22.x
- pnpm 9.12.0
- Java JDK 17
- Android Studio + Android SDK Platform 36 + Build Tools 36 + Platform Tools
- Android phone နှင့် USB debugging (device test အတွက်)

PowerShell မှာ စစ်ပါ—

```powershell
node --version
corepack --version
java -version
pnpm --version
```

## 2. Dependency / Tests

Project folder ထဲမှာ—

```powershell
corepack enable
corepack prepare pnpm@9.12.0 --activate
pnpm install
pnpm check
pnpm test
pnpm test:companion
pnpm android:doctor
```

ဒီ source အတွက် Companion Node tests 38/38 အောင်မြင်ခဲ့တယ်။ ဒီ environment မှာ full `pnpm check` သို့မဟုတ် Android build ကို မလုပ်ရသေးတဲ့အတွက် မင်း laptop ပေါ်မှာ အဲဒီအဆင့်တွေကို စမ်းရမယ်။

## 3. Debug APK ထုတ်ရန်

```powershell
pnpm android:build:debug
```

ပုံမှန် output—

```text
android/app/build/outputs/apk/debug/app-debug.apk
```

ဒီ build မှာ version `1.2.0`၊ Android `versionCode 3` ဖြစ်တယ်။ Source ZIP ထဲက Kotlin native module ပြောင်းလဲမှုတွေကိုပါ ထည့်ဖို့ custom Android development build ပြန်တည်ဆောက်ရမယ်။ Expo Go ထဲမှာ NFC/USB/paired-Bluetooth native features မပေါ်ဘူး။

## 4. Termux Companion (ဖုန်းပေါ် No-Root)

```sh
pkg update
pkg install nodejs openssl -y
mkdir -p ~/enigma-companion ~/enigma-evidence ~/enigma-apks ~/enigma-output ~/enigma-reports
```

ZIP ထဲက `companion/` directory contents ကို `~/enigma-companion/` ထဲကူးပါ။ ပြီးရင်—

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

`ENIGMA_ALLOWED_TARGETS` ထဲမှာ ကိုယ်ပိုင် သို့မဟုတ် စာဖြင့်ခွင့်ပြုထားတဲ့ exact host တွေကိုသာ ထည့်ပါ။ Wildcard/CIDR မထည့်ပါနှင့်။ Termux No-Root UID ဖြစ်လို့ Nmap OS fingerprint အတွက်လိုအပ်တဲ့ UID 0 gate မပြည့်နိုင်ပါ။

Companion က bearer token ပြမယ်။ ENIGMA X → Settings → Native Runtime & Companion မှာ `http://127.0.0.1:8765` နဲ့ token ထည့်ပါ။

## 5. Kali / Linux Companion Tools

လိုအပ်တဲ့ binary တွေကို trusted package source ကနေ ကိုယ်တိုင် install လုပ်ပါ။

```sh
command -v nmap nuclei msfconsole jadx apktool searchsploit tshark iw
```

စစ်ဆေးရန်—

- Nmap/Nuclei အတွက် exact-host allowlist နဲ့ app scope နှစ်ခုလုံး လိုအပ်တယ်။
- SearchSploit က local Exploit-DB metadata reference သာရှာတယ်။
- PCAPNG အတွက် `tshark` လိုတယ်။
- Wi-Fi capability action က `iw list` ကို read-only စစ်တာသာဖြစ်တယ်။ Monitor mode မဖွင့်ဘူး၊ capture/injection မလုပ်ဘူး။
- Tool binary ရှိတာက version/configuration/permission ပြည့်စုံတယ်ဆိုတာ မဟုတ်ဘူး။

## 6. Research Engines / Forensics

Evidence file တွေကို `ENIGMA_EVIDENCE_DIR` အောက်မှာထားပါ။ ဥပမာ—

```text
~/enigma-evidence/
  cases/
    case-001/
      scan.xml
      server.log
      capture.pcap
```

App → Research Engines မှာ—

- HAR/OpenAPI/PCAP/Nmap XML/Manifest/Logs ကို offline review လုပ်နိုင်တယ်။
- Subdomain/DNS/CVE/Exploit-DB actions တွေမှာ သက်ဆိုင်ရာ scope/provider/tool လိုတယ်။
- **REGISTER EVIDENCE** မှာ path နဲ့ Case ID ထည့်ရင် SHA-256 hash ထုတ်ပြီး `.enigma-x-evidence-chain.jsonl` ထဲ append လုပ်မယ်။
- **VERIFY EVIDENCE CHAIN** က journal links နဲ့ register လုပ်ထားတဲ့ evidence file bytes တွေကို ပြန်စစ်မယ်။ `MISMATCH`, `MISSING` တွေ့ရင် မူရင်း evidence ကို overwrite မလုပ်ဘဲ စုံစမ်းပါ။

ဒီ journal က local hash-linked tamper-evident မှတ်တမ်းသာဖြစ်တယ်။ Digital signature၊ independent timestamp၊ write-once media သို့မဟုတ် certified forensic custody မဟုတ်ပါ။ Journal ကို evidence files နဲ့အတူ backup သီးခြားယူထားပါ။

## 7. Wireless Native Inventory

Android custom build ပြီးမှ Research Engines → Wireless / Passive Only ထဲက—

- BLE: short passive advertisement observation၊ address ကို pseudonymous ID ပြောင်းပြတယ်။
- Paired Bluetooth: ချိတ်ပြီးသား device metadata ကိုသာပြတယ်။ Android 12+ မှာ Bluetooth Connect permission တောင်းမယ်။
- NFC: user ကစတင်တဲ့ reader-mode မှာ tag technology/NDEF record metadata သာပြမယ်။ Payload content မဖော်ပြ၊ tag မရေးပါ။
- USB: connected USB Host descriptor/interface metadata သာပြမယ်။ Device ကို open/control မလုပ်ပါ။

Hardware မရှိ/permission မရ/native build မရှိရင် feature ကို မရနိုင်ကြောင်း ပြမယ်။ အဲဒါကို success အဖြစ် မတွက်ပါ။

## 8. Report Export

Advanced Systems → Report Engine မှာ PDF သို့မဟုတ် UTF-8 HTML report ထုတ်နိုင်တယ်။ PDF built-in font က Latin-only ဖြစ်နေသေးတယ်။ မြန်မာစာအတွက် HTML export ကိုရွေးပြီး browser နဲ့ဖွင့်ပါ၊ ပြီးရင် **Print → Save as PDF** ကိုသုံးပါ။ Print result က viewing device/browser မှာရှိတဲ့ Burmese font အပေါ်မူတည်တယ်။

## 9. မပြီးသေးတဲ့အပိုင်း

SQLi/XSS/SSRF/IDOR/Directory Traversal active test execution၊ full Metasploit exploit/session control၊ Wi-Fi monitor-mode capture၊ NFC/USB write/control၊ dynamic malware sandbox၊ interactive wireless protocol capture၊ native APK build/signing နဲ့ Redmi K80 Pro physical test တို့ မပြီးသေးပါ။ ဒီ version မှာ အဲဒီအရာတွေကို အလုပ်လုပ်သလို မပြထားဘူး။
