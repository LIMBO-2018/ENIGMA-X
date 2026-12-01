# ENIGMA X v1.3.0 — Build & Companion Guide (မြန်မာ)

ဒီဟာက မူရင်း ENIGMA X project ကို ဆက် upgrade လုပ်ထားတာဖြစ်တယ်။ Project အသစ်မဟုတ်ဘူး။ Source ZIP ထဲမှာ `node_modules` နဲ့ APK မပါဘူး။

## 1. Fujitsu Windows laptop လိုအပ်ချက်

- Node.js 22.x
- pnpm 9.12.0
- Java JDK 17
- Android Studio + Android SDK Platform 36 + Build Tools 36 + Platform Tools

PowerShell မှာစစ်ပါ—

```powershell
node --version
java -version
pnpm --version
```

## 2. Install / Test / Debug APK

```powershell
corepack enable
corepack prepare pnpm@9.12.0 --activate
pnpm install
pnpm test:companion
pnpm check
pnpm test
pnpm android:doctor
pnpm android:build:debug
```

APK path: `android/app/build/outputs/apk/debug/app-debug.apk`။ App version `1.3.0`၊ Android versionCode `4`။ NFC/USB native changes ပါတဲ့အတွက် Expo Go မဟုတ်ဘဲ native development build ပြန်တည်ဆောက်ရမယ်။

## 3. Companion အခြေခံ setup

Termux/Linux host မှာ Node.js 22, OpenSSL နဲ့ လိုအပ်တဲ့ tool တွေ install လုပ်ပါ။ Evidence/report/key folders သီးခြားထားပါ။

```sh
mkdir -p ~/enigma-companion ~/enigma-evidence ~/enigma-apks ~/enigma-output ~/enigma-reports ~/enigma-keys
export ENIGMA_COMPANION_HOST=127.0.0.1
export ENIGMA_COMPANION_PORT=8765
export ENIGMA_ALLOWED_TARGETS='your-owned-lab.example,192.0.2.10'
export ENIGMA_EVIDENCE_DIR="$HOME/enigma-evidence"
export ENIGMA_EVIDENCE_KEY_DIR="$HOME/enigma-keys"
export ENIGMA_APK_DIR="$HOME/enigma-apks"
export ENIGMA_OUTPUT_DIR="$HOME/enigma-output"
export ENIGMA_REPORT_DIR="$HOME/enigma-reports"
node companion/server.mjs
```

`ENIGMA_ALLOWED_TARGETS` ထဲမှာ ကိုယ်ပိုင် သို့မဟုတ် စာဖြင့်ခွင့်ပြုထားတဲ့ exact host တွေကိုသာ ထည့်ပါ။ Wildcard/CIDR မထည့်ပါနဲ့။ Same phone Termux က `http://127.0.0.1:8765` သုံးနိုင်တယ်။ Remote Companion က HTTPS မဖြစ်မနေလိုတယ်။

## 4. Web safe active checks

App → Research Engines → Non-destructive web checks မှာ URL နဲ့ query parameter name ထည့်ပါ။ App Scope ထဲက domain ဖြစ်ရမယ်၊ Companion `ENIGMA_ALLOWED_TARGETS` ထဲမှာလည်း exact host ပါရမယ်၊ ပြီးရင် confirmation dialog ကို ကိုယ်တိုင်အတည်ပြုပါ။

ဒီ feature က bounded GET request ၄ ခုသာပို့တယ်—SQL error disclosure canary၊ inert XSS reflection marker၊ anonymous GET access smoke test နဲ့ random non-existent path sentinel။ Cookie/Auth မပို့၊ redirect မလိုက်၊ data မပြောင်းဘူး။ SSRF ကို internal IP/cloud metadata တောင်းပြီး မစမ်းဘဲ `MANUAL LAB VERIFICATION REQUIRED` အဖြစ်ပြတယ်။ IDOR အတွက် အမှန်တကယ် cross-account စမ်းသပ်ဖို့ test accounts နှစ်ခုနဲ့ object pair ကို လူကိုယ်တိုင်စီစဉ်ရမယ်။ ဒီဟာ full exploit scanner မဟုတ်ဘူး။

## 5. Metasploit lab session cleanup

Dedicated isolated lab မှာသာ `ENIGMA_LAB_MODE=1` ဖွင့်ပါ။ Status ကို စစ်ပြီး session ID ကိုယူပါ။ Research Engines မှာ ရပ်လိုတဲ့ numeric session ID ထည့်ပြီး confirmation လုပ်ပါ။ ဒီ action က selected session ကိုပဲ stop လုပ်တယ်။ Interactive msfconsole, module launch, payload generation/deployment နဲ့ target shell မပါဘူး။

## 6. Wi-Fi metadata capture

ဒီ action က Android phone ပေါ်မှာမဟုတ်ဘဲ Companion Linux host ပေါ်မှာသာ run တယ်။ Monitor-mode support ရှိတဲ့ adapter/driver၊ tshark နဲ့ authorized WLAN လိုတယ်။

```sh
export ENIGMA_WIFI_CAPTURE_ENABLED=1
export ENIGMA_WIFI_INTERFACE_ALLOWLIST='wlan1mon'
export ENIGMA_WIFI_BSSID_ALLOWLIST='AA:BB:CC:DD:EE:FF'
```

App ထဲမှာ allowlisted interface နဲ့ BSSID တူညီတဲ့ value ထည့်ပြီး 5–20 seconds တောင်းပါ။ Output က frame timestamp, subtype နဲ့ RSSI သာဖြစ်တယ်။ PCAP/payload, handshake, injection, deauthentication မပါဘူး။ Driver/permission မပံ့ပိုးရင် failure ပြမယ်။

## 7. NFC / USB Android features

Custom APK install ပြီး Research Engines မှာ NFC text write ကို ကိုယ်ပိုင် spare NDEF tag ပေါ်မှာသာ စမ်းပါ။ Existing NDEF message ကို plain text record တစ်ခုနဲ့ အစားထိုးနိုင်တယ်။ Non-NDEF/read-only tag ကို format မလုပ်ဘူး။ USB Host မှာ Android permission dialog ကို ခွင့်ပြုပြီး standard device/configuration descriptor ကိုသာဖတ်တယ်။ Vendor control/HID/firmware/storage writes မလုပ်ဘူး။

## 8. Dynamic Malware Sandbox (CAPE)

CAPE ကို သီးခြား host/VM တွင် ကိုယ်တိုင် install/configure လုပ်ပါ။ CAPE သည် malware sample ကို analysis VM ထဲမှာ execute လုပ်ပြီး behavior/artifacts စုဆောင်းတဲ့ sandbox ဖြစ်တယ်။ <Link url="https://capev2.readthedocs.io/en/latest/introduction/what.html" title="CAPE overview" />။

CAPE VM ကို disposable snapshot, host isolation, egress-blocked/controlled network, separate management network, authenticated API နဲ့ ထားပါ။ Public internet ပေါ်ကို CAPE API ကို မဖွင့်ပါနဲ့။ `ENIGMA_EVIDENCE_DIR` ထဲမှာ sample ထားပြီး config ကို—

```sh
export ENIGMA_CAPE_URL='http://127.0.0.1:8000'
export ENIGMA_CAPE_API_TOKEN='replace-with-a-long-token'
export ENIGMA_CAPE_SUBMIT_ENABLED=1
export ENIGMA_CAPE_ALLOW_REMOTE=0
```

CAPE `/apiv2/` ထဲက သင့် instance မှာ အတည်ပြုထားတဲ့ API endpoint တွေကိုလိုအပ်ရင် `ENIGMA_CAPE_SUBMIT_PATH` နဲ့ `ENIGMA_CAPE_STATUS_PATH_TEMPLATE` ဖြင့် override လုပ်ပါ။ API docs က instance အလိုက် endpoint အတိအကျကို ပြတယ်။ <Link url="https://capev2.readthedocs.io/en/latest/usage/api.html" title="CAPE REST API" />။ မသိတဲ့ sample ကို မတင်ခင် retention/data-sharing policy စစ်ပါ။ CAPE result တစ်ခုတည်းက malware verdict အတည်ပြုချက်မဟုတ်ဘူး။

## 9. Signed Evidence + Independent Timestamp

`ENIGMA_EVIDENCE_KEY_DIR` ကို evidence folder ပြင်ပရှိ protected folder သတ်မှတ်ပါ။ Private key ကို 0600 permission နဲ့ ထိန်းသိမ်းပြီး backup ကို encrypted/offline ထားပါ။ App မှာ Register Evidence → Export Public Key → Verify Chain လုပ်ပါ။ Public key/fingerprint ကို independent trusted record တစ်ခုမှာ သီးခြားသိမ်းပါ။

RFC 3161 timestamp အတွက် trusted TSA နဲ့ CA bundle လိုတယ်—

```sh
export ENIGMA_TSA_URL='https://your-trusted-tsa.example/rfc3161'
export ENIGMA_TSA_CA_FILE="$HOME/tsa-trust/tsa-ca.pem"
export ENIGMA_OPENSSL_PATH="$(command -v openssl)"
```

Timestamp action က verify အောင်မြင်မှ `TIMESTAMP_VERIFIED` ပြမယ်။ TSA/CA မရှိရင် `NOT_CONFIGURED` ပဲပြမယ်။ ဒါက certified forensic chain-of-custody သို့မဟုတ် legal admissibility ကို အလိုအလျောက်အာမခံတာ မဟုတ်ဘူး။ သင့် jurisdiction ရဲ့ evidence procedure လိုက်နာပါ။

## 10. မြန်မာစာ Unicode PDF

Companion host မှာ WeasyPrint သို့မဟုတ် Chromium/Chrome/Edge နဲ့ Myanmar Unicode font တစ်ခု install လုပ်ပါ။ Linux environment မှာ WeasyPrint သုံးနိုင်ရင်—

```sh
export ENIGMA_PDF_WEASYPRINT="$(command -v weasyprint)"
# Alternative: export ENIGMA_PDF_BROWSER="$(command -v chromium)"
```

Windows Companion ကိုသုံးရင် Edge executable ရှိ/မရှိ စစ်ပြီး PowerShell မှာ—

```powershell
$edge = "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
Test-Path $edge
$env:ENIGMA_PDF_BROWSER = $edge
```

Noto Sans Myanmar သို့မဟုတ် Pyidaungsu လို font ရှိ/မရှိ စစ်ပါ။ Renderer က local font တွေကိုသုံးပြီး PDF ဖန်တီးတယ်။ Renderer binary မရှိရင် HTML report ကိုဖွင့်ပြီး Print → Save as PDF သုံးနိုင်တယ်။ Unicode PDF ရဲ့ rendering ကို တကယ့် host ပေါ်မှာ font shaping နဲ့ page breaks အပါအဝင် စစ်ဆေးရမယ်။

## 11. အရေးကြီးကန့်သတ်ချက်များ

Metasploit exploit launcher/interactive shell မပါဘူး။ SQLi/XSS/SSRF/IDOR/Traversal ကို full exploit အဖြစ် စမ်းမထားဘူး။ Wi-Fi injection/deauth၊ arbitrary USB control၊ unbounded NFC writes မပါဘူး။ Digital signature/TSA timestamp သည် independent proof များဖြစ်နိုင်သော်လည်း forensic certification မဟုတ်ဘူး။ Android build နဲ့ Redmi K80 Pro physical validation ကို လုပ်ပြီးမှ production release လို့ သတ်မှတ်ပါ။
