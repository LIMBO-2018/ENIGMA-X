# ENIGMA X v0.3.0 — Build Guide (မြန်မာ)

ဒီ version က v0.2.0 ကိုပဲ ဆက်ပြင်ထားတာဖြစ်တယ်။ Project အသစ်မဟုတ်ဘူး။ Android Native Runtime Module အသစ်ပါလာတဲ့အတွက် Expo Go တစ်ခုတည်းနဲ့ native feature ကို မစမ်းနိုင်တော့ဘူး။ Development Build လိုတယ်။

## 1. ZIP ဖြည်ပြီး dependency တင်ရန်

Project folder ထဲက Terminal ကိုဖွင့်ပါ။

```bash
pnpm install
```

`pnpm` မရှိလျှင် Corepack ဖြင့် enable လုပ်ရန် ကြိုးစားနိုင်သည်။

```bash
corepack enable
corepack prepare pnpm@9.12.0 --activate
```

## 2. TypeScript နဲ့ tests စစ်ရန်

```bash
pnpm check
pnpm test
```

နှစ်ခုစလုံး အောင်မြင်မှ နောက်တစ်ဆင့်တက်ပါ။ Error ရှိရင် error စာသားအပြည့်အစုံကို သိမ်းထားပါ။

## 3. Android native project ထုတ်ရန်

```bash
npx expo prebuild --platform android
```

ဒီအဆင့်က `modules/enigma-runtime` ကို Android project ထဲ autolink လုပ်ပေးဖို့ လိုအပ်တယ်။

## 4. Development APK တည်ဆောက်ရန်

Android SDK, Java/Gradle နှင့် USB debugging ချိတ်ထားတဲ့ Android device ရှိရင်—

```bash
npx expo run:android
```

ဒီ command မအောင်မြင်သေးလျှင် Android SDK/Java/Gradle environment အရင်ပြင်ရမယ်။ Expo Go ထဲက QR scan တစ်ခုတည်းနဲ့ Native Runtime Module မရနိုင်ဘူး။

## 5. Termux Companion စမ်းရန်

Termux ထဲမှာ—

```bash
pkg update
pkg install nodejs openssl
```

Project ZIP ထဲက `companion/server.mjs` ကို Termux ထဲက folder တစ်ခုသို့ ကူးထည့်ပြီး—

```bash
node ~/enigma-companion/server.mjs
```

Terminal ထဲမှာ ပြတဲ့ token ကို ENIGMA X → Settings → Native Runtime & Companion မှာ ထည့်ပါ။ URL က—

```text
http://127.0.0.1:8765
```

`TEST CONNECTION & SAVE` ကိုနှိပ်ပါ။ Server လည်ပတ်နေဖို့ Termux ကိုပိတ်မထားပါနဲ့။

## 6. လုံခြုံရေးကန့်သတ်ချက်

- Companion token ကို public မတင်ပါနှင့်။
- Loopback မဟုတ်တဲ့ remote server အတွက် HTTPS certificate မှန်ကန်ရမယ်။
- ဒီ version က tool ရှိ/မရှိသာ စစ်တယ်။ Tool ကို မ run သေးဘူး။
- Root detection က heuristic ဖြစ်ပြီး root permission အသုံးပြုနိုင်ကြောင်း အာမခံမထားဘူး။
- Bluetooth, NFC, USB ကို အခု version မှာ hardware/permission ရှိမရှိသာ စစ်တယ်။

## 7. Redmi K80 Pro Device Validation

Build/install ပြီးလျှင် Settings → Native Runtime & Companion ကိုဖွင့်ပြီး Native Bridge `AVAILABLE` ဖြစ်မဖြစ် စစ်ပါ။ Device model, Android API, hardware features နဲ့ permission states ကို screenshot ယူပါ။ `MISSING` သို့မဟုတ် `ERROR` ဖြစ်လျှင် build log နဲ့ screenshot ကို ပြန်စစ်ရမယ်။
