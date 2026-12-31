# Badban (بادبان) برای ویندوز — نسخهٔ Rust

<p align="center"><img src="docs/logo.png" alt="Badban logo" width="160"></p>

<p align="center">
  <img src="docs/screenshot.png" alt="صفحهٔ ورود Badban" width="420">
</p>

Badban (نام قبلی: WindBro) یک اپ کامل دوتبی روی ویندوز است که از اول با
**Rust** بازنویسی شده؛ هم کد برنامه و هم رابط کاربری (Dioxus Desktop +
WebView2)، بدون هیچ جاوااسکریپت دست‌نویس:

- **تب Aether (پیش‌فرض، بدون حساب):** اتصال مستقیم با هستهٔ
  [Aether](https://github.com/CluvexStudio/Aether) به WARP؛ پروتکل‌های
  MASQUE HTTP/2 (پیش‌فرض)، MASQUE HTTP/3، WireGuard، gool و mim —
  بدون Tor و Psiphon. UDP برای تماس و بازی فعال است و IP خروجی، IP وارپ است.
- **تب Windscribe (با حساب خودتان):** ترافیک با موتور sing-box از
  سرورهای پروکسی HTTPS واینداسکرایب روی پورت ۴۴۳ رد می‌شود؛ حالت
  ترکیبی پیش‌فرض، Aether را از داخل همان پروکسی رد می‌کند تا UDP هم
  فعال شود (با fallback خودکار به TCP-only).

تب فعال همان است که وصل می‌شود و تنظیمات بین هر دو تب مشترک است.

> این پروژه هیچ ارتباط رسمی‌ای با Windscribe یا sing-box ندارد و از API
> خصوصی کلاینت Windscribe با حساب خودتان استفاده می‌کند. اگر Windscribe
> آن API را تغییر دهد ممکن است از کار بیفتد و شرایط استفادهٔ Windscribe
> هم ممکن است محدودش کند. با مسئولیت خودتان استفاده کنید.

نسخهٔ اصلی Python روی branch `main` دست‌نخورده باقی مانده؛ این branch
(`rust-redesign`) بازنویسی کامل Rust است.

## امکانات

- **اسکنر اندپوینت** با `--scan` خود هستهٔ Aether (هندشیک واقعی،
  حالت‌های turbo تا ironclad) و لاگ زنده؛ **اسکن خودکار هنگام اتصال**
  وقتی اندپوینت دستی نباشد، **اولویت اندپوینت دستی** و بازگشت به
  خودکار با پاک‌کردن آن
- **وایرگارد قوی + موتور هوشمند فوق‌خودکار:** ترکیب‌های
  noize/fragment/opener، پورت‌های جایگزین و چرخش اندپوینت را خودش
  تست و ترکیب می‌کند و ترکیب برنده را برای اتصال بعدی ذخیره می‌کند
- `--tls-verify` اجباری روی همهٔ اجراهای Aether و ECH همیشه خاموش
- Aether باینری رسمی **دست‌نخوردهٔ v2.5.0** به‌صورت فرایند جدا با هش
  پین‌شده و لایسنس AGPL-3.0 (`engine/LICENSE-aether`)؛ هیچ کد Aether
  داخل Badban لینک نشده و کمک‌یارهای Tor/Psiphon همراهش نیستند

- رابط فارسی راست‌چین با فونت وزیرمتن، دکمهٔ توان دایره‌ای تمیز و گزینهٔ انگلیسی
- ورود با نام کاربری/رمز عبور، کد دومرحله‌ای (2FA) و کپچای کشویی با اسلایدر واقعی و ارسال خودکار هنگام رها کردن (در صورت خطا کپچای تازه همان‌جا جایگزین می‌شود)
- فهرست سرورها با پرچم واقعی کشورها، جست‌وجو، پینگ TLS و انتخاب
  سریع‌ترین سرور، علاقه‌مندی‌ها و اخیرها
- sing-box نسخهٔ **1.14.11** (آخرین پایدار) که در CI از ریلیز رسمی
  دانلود و با SHA-256 پین‌شده بررسی می‌شود
- رابط کاربری بدون دسترسی ادمین؛ فقط helper تونل هنگام اتصال با UAC
  بالا می‌آید و هش موتور را بررسی می‌کند. کیل‌سوییچ WFP فقط از ترافیکِ خارج از
  تونل در زمان قطع ناگهانی موتور جلوگیری می‌کند و با «قطع»، شکست اتصال یا خروج
  کاملاً برداشته می‌شود
- «متصل» فقط بعد از probe واقعی مسیر پروکسی و گرفتن IP عمومی اعلام می‌شود
- یک هاست ثابت در کل نشست: سریع‌ترین هاست قبل از اتصال با پینگ واقعی
  TLS انتخاب و با همان IP پین می‌شود؛ وسط کار هیچ جابه‌جایی هاستی
  نیست (بدون urltest) و reconnect هم فقط به همان هاست است
- watchdog سلامت اتصال: هر ۲۰ ثانیه مسیر پروکسی از همان هاست پین‌شده
  تست می‌شود؛ اگر IP خروجی سمت Windscribe عوض شود نمایش IP به‌روز
  می‌شود و اگر اتصال واقعاً بیفتد، اپ «در حال اتصال دوباره» نشان
  می‌دهد و خودش به همان سرور وصل می‌شود — دیگر «متصل» دروغین نیست.
  (اگر خود Windscribe برای هر اتصال IP خروجی جدا بدهد، از سمت کلاینت
  قابل پین‌کردن نیست؛ هر کاری از سمت ما ممکن بود انجام شده.)
- سرعت زندهٔ دانلود/آپلود در کارت وضعیت
- tray، تک‌نمونه (single-instance)، دکمهٔ «خروج» همیشه در نوار بالا و خروج
  کامل با بستن پنجره؛ helper هم با بسته شدن یا بسته‌شدن اجباری UI ظرف نیم
  ثانیه خودش تونل و فیلترها را پاک می‌کند
- لاگ پالایش‌شده (redacted) و خروجی امن لاگ

## امنیت

- رمز عبور، کد دومرحله‌ای و اعتبارنامهٔ پروکسی **هرگز ذخیره یا لاگ
  نمی‌شوند**؛ فقط هش نشست با DPAPI ویندوز نگهداری می‌شود.
- دامنه‌های API فقط به‌صورت hardcoded و با allowlist سخت‌گیرانهٔ
  پسوند hostname سرورها.
- هیچ پروکسی محلی بدون احراز هویت و هیچ دورزدن تونل با نام پروسس وجود
  ندارد؛ فقط مسیر دقیق فایل اجرایی خود Badban و sing-box و Aether مستقیم است.
- کانفیگ حاوی اعتبارنامه فقط در فایل تصادفیِ پوشهٔ محافظت‌شده با حذف
  قطعی نوشته می‌شود.

## دانلود

آخرین نسخه را از صفحهٔ
[Releases](https://github.com/xemadx/windbro/releases) بگیرید:
نصب‌کنندهٔ `setup-x64.exe` یا نسخهٔ قابل‌حمل `portable-x64.zip`، همراه
با فایل `SHA256SUMS` برای بررسی سلامت دانلود.

> ⚠️ فایل‌ها امضای کد (code signing) ندارند؛ ممکن است Windows
> SmartScreen هنگام اجرا هشدار بدهد.

## بیلد از سورس

پیش‌نیاز: Rust پایدار (نسخه در `rust-toolchain.toml`) روی ویندوز و
WebView2 Runtime.

```powershell
cargo build --release --locked
cargo test --locked --all-features
```

بیلد رسمی، تست‌ها، بررسی کانفیگ با sing-box واقعی، ساخت نصب‌کننده و
تست نصب/حذف در GitHub Actions روی همین branch انجام می‌شود
(`.github/workflows/rust.yml`).

## محدودیت‌ها

- بدون امضای کد؛ SmartScreen ممکن است هشدار بدهد.
- کیل‌سوییچ WFP داینامیک است: اگر helper کشته شود فیلترها برداشته
  می‌شوند تا برنامه دوباره باز شود.
- UDP عمومی رد می‌شود (ماهیت پروکسی HTTPS روی TCP).
- API خصوصی Windscribe است؛ ریسک تغییر API و شرایط استفاده وجود دارد.

## لایسنس

[GPL-3.0-or-later](LICENSE). مؤلفه‌های شخص ثالث در
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) آمده‌اند.

---

## English summary

WindBro for Windows, rewritten from scratch in **100% Rust** (app code
and UI; Dioxus Desktop + WebView2, no hand-written JavaScript). It
routes the whole PC through Windscribe's HTTPS proxy servers on port
443 using the pinned sing-box 1.14.11 engine, for networks that block
normal VPN protocols. Persian RTL UI by default with an English
toggle, real country flags, slider captcha + 2FA login, TLS ping and
fastest-server selection. Only the session hash is stored (Windows
DPAPI); passwords and proxy credentials are never stored or logged.
Non-admin UI with an elevated tunnel helper (UAC), WFP kill switch,
and "Connected" only after a real proxy probe.

Unofficial project, not affiliated with Windscribe or sing-box; it
uses Windscribe's private client API with your own account and may
break or be restricted by Windscribe's terms. Downloads (installer +
portable zip + SHA256SUMS) are on the
[Releases](https://github.com/xemadx/windbro/releases) page; builds are
not code-signed, so SmartScreen may warn. Licensed GPL-3.0-or-later.
The original Python version remains untouched on `main`.
