# ENIGMA X v0.4.0 — မြန်မာ Build / Companion Guide

ဒီ release က v0.3.0 ကို ဆက်ပြင်ထားတာဖြစ်ပြီး project အသစ်မဟုတ်ပါ။ Android app ကနေ သီးခြား Termux သို့မဟုတ် Kali/Linux Companion ကို authenticated connection နဲ့ အသုံးပြုပြီး fixed tool jobs တွေ run လုပ်နိုင်ပါတယ်။

## ၁။ ZIP ကို ဖြည်ပါ

`ENIGMA-X-source-v0.4.0.zip` ကို laptop ပေါ်မှာ Extract လုပ်ပါ။ Project folder ထဲကနေ terminal ဖွင့်ပါ။

```bash
pnpm install
pnpm check
pnpm test
pnpm test:companion
```

Android development build အတွက် native module ပါတဲ့အတွက် Expo Go မဟုတ်ဘဲ development build / EAS local build workflow ကို သုံးရပါမယ်။ APK ကို ဒီ source audit မှာ မတည်ဆောက်ရသေးပါ။

## ၂။ Termux မှာ Companion စတင်ရန်

Termux ကိုဖွင့်ပြီး Node.js နဲ့ OpenSSL ထည့်ပါ။ APK ကို Downloads ကနေ static analysis လုပ်မယ်ဆိုရင် shared storage ခွင့်ပြုပါ။

```bash
pkg update
pkg install nodejs openssl -y
node --version
openssl version
termux-setup-storage
mkdir -p ~/enigma-companion
```

ZIP ကိုဖြည်ထားတဲ့ laptop/source directory ထဲက `companion` folder **အတွင်းရှိဖိုင်များ** ကို Termux `~/enigma-companion/` ထဲကူးပါ။ Folder အမည်ထပ်မပေါ်အောင် `server.mjs` ကို `~/enigma-companion/server.mjs` မှာ ရှိနေကြောင်း စစ်ပါ။ ကိုယ်ပိုင်/ခွင့်ပြုထားတဲ့ host တစ်ခုချင်းစီကို သတ်မှတ်ပါ။

```bash
cd ~/enigma-companion
export ENIGMA_ALLOWED_TARGETS='192.168.10.20,lab.example.com'
export ENIGMA_APK_DIR="$HOME/storage/shared/Download"
unset ENIGMA_LAB_MODE
node ./server.mjs
```

Server က `http://127.0.0.1:8765` နဲ့ token တစ်ခု ပြပါမယ်။ Token ကို ENIGMA X → Settings → Native Runtime & Companion ထဲထည့်ပြီး `TEST CONNECTION & SAVE` နှိပ်ပါ။

## ၃။ Kali/Linux Companion

Nmap/Nuclei/JADX/APKTool/Metasploit ကို မိမိပိုင် Kali/Linux environment ထဲမှာ သီးခြား install လုပ်ပြီး `PATH` မှာတွေ့ရကြောင်း စစ်ပါ။ Companion က tool ကို အလိုအလျောက် install မလုပ်ပါဘူး။

```bash
command -v node nmap nuclei jadx apktool msfconsole
export ENIGMA_ALLOWED_TARGETS='192.168.56.101,lab.example.test'
export ENIGMA_APK_DIR="$HOME/enigma-apk-input"
mkdir -p "$ENIGMA_APK_DIR"
node companion/server.mjs
```

ဖုန်းနဲ့ အခြားကွန်ပျူတာက Companion ကို ချိတ်မယ်ဆိုရင် HTTPS လိုအပ်တယ်။ TLS certificate မရှိဘဲ `0.0.0.0` bind မလုပ်ပါနဲ့။

## ၄။ Tool တစ်ခုချင်းစီ အသုံးပြုရန်

**Nmap:** Arsenal → Network Reconnaissance → Open Real Tool Execution။ Target ကို host/IP တစ်ခုတည်းပဲ ထည့်ပါ။ App scope ထဲမှာ ရှိရမယ်။ `Allowed Testing Methods` ထဲမှာ `Nmap service discovery` ထည့်ထားရမယ်။ Companion `ENIGMA_ALLOWED_TARGETS` ထဲမှာလည်း တူညီတဲ့ host ပါရမယ်။

**Nuclei:** Vulnerability Engine → Execution Console။ `Nuclei vulnerability scanning` ကို Allowed Testing Methods ထဲထည့်ထားရမယ်။ Fixed profile သည် `tech,misconfig` tags နှင့် info/low/medium severity သာဖြစ်တယ်။

**JADX / APKTool:** APK file ကို `ENIGMA_APK_DIR` ထဲထားပြီး app မှာ `sample.apk` လို relative filename ထည့်ပါ။ File size 150 MB ထက်မကျော်ရ။ Output folder ကို Companion က `.enigma-x-results` ထဲမှာ ဖန်တီးမယ်။ APK ကို install/run မလုပ်ပါဘူး။

**Metasploit Lab Status:** App မှာ LAB MODE ကိုရွေးပြီး active lab scope တစ်ခုနဲ့ `Controlled lab validation` ကို Allowed Testing Methods ထဲမှာ ထည့်ထားရမယ်။ Dedicated isolated lab machine မှာသာ `ENIGMA_LAB_MODE=1` သတ်မှတ်ပါ။ ဒီ release က `version` နဲ့ `db_status` ကိုသာ query လုပ်တယ်။ Exploit, payload သို့မဟုတ် session မ run ပါ။

## ၅။ Scope စည်းမျဉ်း

- `ENIGMA_ALLOWED_TARGETS` မှာ wildcard/CIDR မထည့်ရ။ Exact host/IP သာထည့်ရ။
- Nmap/Nuclei တစ်ကြိမ်လျှင် host တစ်ခုသာ scan လုပ်တယ်။ CIDR target ရှိရင် CIDR အတွင်းက host တစ်ခုကို သီးခြားထည့်ပါ။
- URL/API path scope များကို ဒီ fixed scanner profile က path-only boundary ကို အပြည့်အဝ enforce မလုပ်နိုင်လို့ ပယ်ချတယ်။
- Excluded host များ/သီးခြား service ကန့်သတ်ချက်များရှိလျှင် scan မလုပ်မီ scope ကို ပြန်စစ်ပါ။
- ကိုယ်ပိုင် သို့မဟုတ် စာဖြင့်ခွင့်ပြုချက်ရထားသော system များကိုသာ စစ်ပါ။

## ၆။ လက်ရှိကန့်သတ်ချက်များ

- Companion မချိတ်ထားရင် tool ကို run မလုပ်နိုင်ပါ။
- Tool binary တစ်ခု `PATH` မှာတွေ့တယ်ဆိုတာ execution အောင်မြင်မယ်လို့ အာမမခံပါ။
- Native Android APK build၊ device install နှင့် Redmi K80 Pro လက်တွေ့စမ်းသပ်မှု မပြီးသေးပါ။
- Job state သည် Companion memory ထဲမှာသာရှိပြီး Companion ရပ်သွားပါက ပျောက်သွားမယ်။
- Metasploit exploit execution၊ Web exploitation workflows၊ Wireless capture၊ PCAP parsing တို့ဟာ နောက် release များအတွက်ပဲ ရှိနေသေးတယ်။
