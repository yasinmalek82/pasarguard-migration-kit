# ماتریس سناریوهای ایمن مهاجرت

این سند مشخص می‌کند ابزار در برابر وضعیت‌های متفاوت چه تصمیمی می‌گیرد. اصل طراحی این است: حالت مبهم به‌جای حدس‌زدن، متوقف می‌شود.

## وضعیت‌های کاربر

| وضعیت مبدأ | رفتار مقصد | گیت ایمنی |
|---|---|---|
| Active و بدون محدودیت حجم | Active و نامحدود | UUID، گروه و Subscription بررسی می‌شود |
| Active با حجم باقی‌مانده | Active با حجم باقی‌مانده | مقدار مصرف‌شده دوباره هدیه داده نمی‌شود |
| حجم تمام‌شده | Disabled با حد نمادین ۱ بایت | مقدار صفر به‌اشتباه Unlimited نمی‌شود |
| Expired یا Disabled | Disabled | هنگام ساخت موقتاً فعال باقی نمی‌ماند |
| On-hold با انقضای منفی | On-hold با Duration | Duration باید مثبت و معتبر باشد |
| بدون Inbound فعال | Block | مگر یک External subscription یکتا و سالم داشته باشد |
| چند External subscription | Block | اپراتور باید منبع معتبر را مشخص کند |
| External subscription مرده | Skip فقط با نام صریح | ابزار باید HTTP 404 یا 410 را خودش ببیند |

## محدودیت IP و دستگاه

`limit_ip` در 3x-ui شمارنده دستگاه نیست. PasarGuard از `hwid_limit` استفاده می‌کند و اعمال آن به ارسال `X-HWID` توسط برنامه کاربر وابسته است. بنابراین تبدیل همیشه اختیاری و صریح است:

### توقف پیش‌فرض

```bash
--ip-limit-policy block
```

اگر حتی یک کاربر `limit_ip > 0` داشته باشد، Preflight آماده نمی‌شود.

### تبدیل به Device/HWID limit

```bash
--ip-limit-policy device
```

در این حالت:

- مقدار مثبت `limit_ip` عیناً به `hwid_limit` نگاشت می‌شود؛
- کاربران دارای `limit_ip=0` مقدار `hwid_limit=0` می‌گیرند تا از محدودیت سراسری ناخواسته Opt-out شوند؛
- Preflight تنظیمات `/api/settings` را می‌خواند؛
- HWID باید در پنل مقصد Enabled باشد؛
- حداقل و حداکثر مجاز مقصد با تمام کاربران کنترل می‌شود؛
- Pilot واقعی با برنامه‌ای که `X-HWID` می‌فرستد، مثل Happ، الزامی است؛
- Gateway هدرهای Device را بدون حذف به PasarGuard عبور می‌دهد.

IP هم‌زمان و Device یک مفهوم نیستند؛ این تبدیل سیاست دسترسی را بهتر می‌کند، ولی بازتولید دقیق رفتار 3x-ui نیست.

### نادیده‌گرفتن آگاهانه

```bash
--ip-limit-policy ignore
```

هیچ `hwid_limit`ای توسط ابزار تنظیم نمی‌شود و این تصمیم در Preflight، Plan ID و Journal ثبت می‌شود.

## برخورد با کاربران موجود مقصد

| برخورد | رفتار |
|---|---|
| Username و UUID یکسان | Adopt؛ هیچ Duplicate ساخته نمی‌شود |
| Username یکسان و UUID متفاوت | Block |
| کاربر مقصد عمداً مرجع است | فقط با همان Username در `--allow-target-authoritative` و `--prefer-target` |
| Alias نام کوتاه با نام دیگر برخورد کند | Block قبل از هر Write |

انتخاب Target-authoritative باید در Preflight و Bulk دقیقاً یکسان باشد؛ در غیر این صورت گزارش رد می‌شود.

## دیتابیس و Resume

- SQLite همیشه Read-only باز می‌شود و `integrity_check` اجرا می‌شود.
- Preflight یک Backup تازه می‌سازد و فایل موجود را Overwrite نمی‌کند.
- Backup و Report باید `0600` باشند.
- تغییر Username، UUID، Sub ID، Group یا External URL گزارش را باطل می‌کند.
- تغییر مصرف حجم گزارش را باطل نمی‌کند؛ Final-sync مقدار جاری را می‌خواند.
- هر کاربر موفق فوراً در Journal ثبت می‌شود.
- اجرای دوباره فقط Pendingها را ادامه می‌دهد.
- تغییر Plan یا سیاست Device باعث تغییر `PLAN_ID` و توقف Resume اشتباه می‌شود.

## Reset دوره‌ای حجم

نسخه‌های 3x-ui ممکن است Enum و نقطه شروع Reset متفاوتی داشته باشند. ابزار فعلاً Reset غیرصفر را Block می‌کند، چون نگاشت حدسی به `day/week/month/year` می‌تواند حجم کاربر را زودتر یا دیرتر Reset کند. این کاربران باید تا اضافه‌شدن Adapter مخصوص نسخه، دستی تصمیم‌گیری شوند.

## Protocol و Flow

- مهاجرت خودکار فعلی فقط هویت VLESS را پشتیبانی می‌کند.
- وجود Relation فعال VMess، Trojan یا Shadowsocks یک Blocker است.
- Flowهای ویژه یا Flow متفاوت میان Inboundها نیازمند `--ack-flow-mapping` و Pilot هستند.
- دسترسی مقصد از Group/Inboundهای PasarGuard می‌آید؛ Inbound مبدأ کپی نمی‌شود.

## Final-sync و Cutover

- شروع Final-sync ابتدا پرچم موفقیت قبلی را باطل می‌کند.
- اگر اجرای Final-sync در میانه قطع شود، Gateway قابل تولید نیست.
- پایان موفق، Fingerprint و زمان UTC ثبت می‌کند.
- Gateway به‌صورت پیش‌فرض Final-sync قدیمی‌تر از ۶۰ دقیقه را رد می‌کند.
- Verifier باید تمام مسیرها را با `--limit 0` و پاسخ HTTP 200 غیرخالی مقایسه کند.
- DNS، Firewall، توقف x-ui و گرفتن پورت قدیمی خودکار نیستند.

## Dual-run

بعد از Cutover لینک Subscription، کانفیگ‌های قدیمی Cache‌شده تا وقتی Xray قدیمی روشن است کار می‌کنند. بنابراین Online دیده‌شدن در هر دو پنل طبیعی است. بازنشستگی مبدأ یک مرحله جداست و فقط پس از افت اتصال‌های قدیمی و داشتن Rollback انجام می‌شود.

## گزارش خطا و بازیابی

هر خطای قابل بازیابی باید شامل این سه بخش باشد:

1. چه چیزی Block شده است؛
2. چرا ادامه ممکن است به کاربر آسیب بزند؛
3. کدام تصمیم یا Command امن، Blocker را رفع می‌کند.

ابزار هیچ مسیر `--force` عمومی برای دورزدن Backup، Preflight، Plan ID یا Final-sync ندارد.

## حذف اتفاقی کاربر مقصد

| وضعیت | رفتار Manager |
|---|---|
| Target حذف شده و Source/Journal هم‌هویت هستند | Dry-run بازیابی با Plan ID |
| Target حذف شده و Source در DB زنده نیست | Block؛ فقط Backup معتبر به‌عنوان `--db` پذیرفته می‌شود |
| Username مقصد دوباره اشغال شده | Block بدون Write |
| UUID یا Sub ID مبدأ با Journal فرق دارد | Block به‌عنوان Identity conflict |
| Target-authoritative حذف شده | Block؛ UUID مستقل مقصد قابل حدس نیست |
| ساخت Target موفق ولی Map/Nginx/Verification شکست خورد | Rollback کاربر جدید، Journal و Map |

حذف‌شدن Source هیچ‌وقت به معنی حذف Target یا Mapping نیست. نبودن مبدأ فقط در Audit نمایش داده می‌شود و تصمیم حذف کاملاً دستی باقی می‌ماند.
