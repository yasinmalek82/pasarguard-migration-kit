# راهنمای کامل مهاجرت 3x-ui به PasarGuard

این ابزار برای مهاجرت کنترل‌شده کاربران از دیتابیس SQLite پنل 3x-ui به PasarGuard ساخته شده است. هدف اصلی این است که:

- اطلاعات کاربران با کنترل و امکان Resume منتقل شود؛
- لینک Subscription فعلی کاربران تغییر نکند؛
- دیتابیس مبدأ در زمان مهاجرت فقط خوانده شود؛
- قبل از هر Write یک Dry-run و `PLAN_ID` وجود داشته باشد؛
- در هر مرحله مسیر بازگشت مشخص باشد.

> این پروژه مستقل و Community-maintained است و بخشی از پروژه رسمی PasarGuard یا 3x-ui نیست.

## هشدار مهم

مهاجرت Production بدون Backup و Pilot انجام ندهید. ابتدا روی دو یا سه حساب متعلق به خودتان آزمایش کنید. API Key، دیتابیس، UUID، Journal، فایل Map و لینک Subscription را در Issue، چت یا Screenshot منتشر نکنید.

## نصب

### نصب از Release

```bash
curl -fLO https://github.com/yasinmalek82/pasarguard-migration-kit/releases/latest/download/pasarguard-migration-kit.tar.gz
curl -fLO https://github.com/yasinmalek82/pasarguard-migration-kit/releases/latest/download/SHA256SUMS
sha256sum -c SHA256SUMS
tar -xzf pasarguard-migration-kit.tar.gz
cd pasarguard-migration-kit-*
sudo ./install.sh
```

### بررسی نصب

```bash
pasarguard-pilot-migrate --help
pasarguard-bulk-migrate --help
pasarguard-gateway-build --help
pasarguard-gateway-verify --help
```

فایل‌ها در `/opt/pasarguard-migration-kit` نصب می‌شوند و Command wrapperها در `/usr/local/bin` قرار می‌گیرند.

## پیش‌نیازها

- Python 3.11 یا جدیدتر؛
- دیتابیس SQLite سالم 3x-ui؛
- آدرس HTTPS پنل PasarGuard؛
- API Key موقت PasarGuard؛
- دسترسی Root برای خواندن دیتابیس و نگهداری Journal؛
- برای Gateway: Nginx، Certificate معتبر دامنه قدیمی و دسترسی به پورت Subscription قبلی.

## مرحله صفر: Preflight و Backup اجباری

Preflight هم‌زمان دیتابیس و مقصد را بررسی می‌کند، Backup سالم می‌سازد و یک Report خصوصی تولید می‌کند. اگر می‌خواهید `limit_ip` کاربران به محدودیت Device/HWID تبدیل شود، ابتدا HWID را در تنظیمات PasarGuard فعال کنید و اجرا کنید:

```bash
sudo pasarguard-preflight \
  --panel 'https://panel.example.com:8000' \
  --backup /root/x-ui-before-pasarguard-migration.db \
  --report /root/pasarguard-preflight.json \
  --ip-limit-policy device
```

برای حذف آگاهانه سیاست IP به‌جای تبدیل، از `--ip-limit-policy ignore` استفاده کنید. حالت پیش‌فرض `block` است و اجازه نمی‌دهد محدودیت IP بی‌صدا گم شود.

فایل Backup موجود هرگز Overwrite نمی‌شود. برای Preflight تازه، نام Backup تازه انتخاب کنید. Report به‌صورت پیش‌فرض ۲۴ ساعت اعتبار دارد و باید همان سیاست IP را در تمام Commandهای Dry-run، Apply و Final-sync تکرار کنید.

اگر Flow ویژه، External subscription یا برخورد کاربر مقصد وجود داشته باشد، Preflight با Blocker متوقف می‌شود و Flag تصمیم لازم را اعلام می‌کند. خروجی قابل استفاده باید دقیقاً `PREFLIGHT READY` باشد. جزئیات رفتارها در [ماتریس سناریوها](SCENARIOS.fa.md) آمده است.

## مرحله اول: Inventory فقط‌خواندنی

```bash
sudo pasarguard-bulk-migrate \
  --panel 'https://panel.example.com:8000' \
  --inventory \
  --write-mapping-template /root/pasarguard-group-map.json
```

API Key در Prompt مخفی وارد می‌شود. این مرحله هیچ Write به PasarGuard ارسال نمی‌کند.

مواردی که باید بررسی شوند:

- تعداد کل کاربران؛
- تعداد Active، Disabled، On-hold و External-only؛
- گروه‌های مبدأ؛
- گروه‌های مقصد و تعداد Inbound tagهای آن‌ها؛
- نبودن Duplicate username/sub-id/UUID؛
- نبودن Relation خراب یا کاربر بدون مسیر اتصال.

## مرحله دوم: Pilot

ابتدا گروه‌های هدف را ببینید:

```bash
sudo pasarguard-pilot-migrate \
  --panel 'https://panel.example.com:8000' \
  --list-groups
```

سپس دو حساب آزمایشی را Dry-run کنید:

```bash
sudo pasarguard-pilot-migrate \
  --panel 'https://panel.example.com:8000' \
  --users pilot_a pilot_b \
  --group-name standard \
  --ip-limit-policy device
```

ابزار `PLAN_ID` چاپ می‌کند و می‌نویسد `NO WRITES SENT`. برای Apply:

```bash
sudo pasarguard-pilot-migrate \
  --panel 'https://panel.example.com:8000' \
  --users pilot_a pilot_b \
  --group-name standard \
  --ip-limit-policy device \
  --apply
```

همان `PLAN_ID` را هنگام درخواست وارد کنید. ابزار بعد از ساخت هر کاربر:

- UUID را بررسی می‌کند؛
- وضعیت و سهمیه را بررسی می‌کند؛
- Subscription را Probe می‌کند؛ اگر پنل هدر HWID را اجباری کرده باشد، ثبت دستگاه مصنوعی انجام نمی‌دهد و تست با کلاینت واقعی را الزامی اعلام می‌کند؛
- در خطا، کاربران تازه‌ساخته‌شده را Rollback می‌کند؛
- Journal را با مجوز `0600` می‌نویسد.

## مرحله سوم: انتخاب استراتژی گروه

### نگاشت گروه‌های قدیمی

```bash
sudo pasarguard-bulk-migrate \
  --panel 'https://panel.example.com:8000' \
  --map '__none__=standard' \
  --map 'family=standard' \
  --map 'vip=premium'
```

### تقسیم متوازن

برای قرارگرفتن هر کاربر در دقیقاً یکی از گروه‌ها:

```bash
sudo pasarguard-bulk-migrate \
  --panel 'https://panel.example.com:8000' \
  --balance-groups 'standard,premium'
```

تقسیم‌بندی Deterministic است؛ یعنی اجرای دوباره با همان کاربران و همان گروه‌ها، Assignment یکسان می‌سازد.

اگر Pilotهای قبلی باید در گروه اول باقی بمانند:

```bash
sudo pasarguard-bulk-migrate \
  --panel 'https://panel.example.com:8000' \
  --balance-groups 'standard,premium' \
  --ip-limit-policy device \
  --pin-first-group pilot_a \
  --pin-first-group pilot_b
```

## مرحله چهارم: Bulk migration

اول Dry-run:

```bash
sudo pasarguard-bulk-migrate \
  --panel 'https://panel.example.com:8000' \
  --balance-groups 'standard,premium' \
  --ip-limit-policy device \
  --pin-first-group pilot_a \
  --pin-first-group pilot_b
```

سپس موج کوچک:

```bash
sudo pasarguard-bulk-migrate \
  --panel 'https://panel.example.com:8000' \
  --balance-groups 'standard,premium' \
  --ip-limit-policy device \
  --pin-first-group pilot_a \
  --pin-first-group pilot_b \
  --preflight-report /root/pasarguard-preflight.json \
  --apply \
  --wave-size 10
```

بعد از بررسی پنل هدف، همان Command را با موج ۲۵تایی تکرار کنید. Journal پیش‌فرض در `/root/pasarguard-bulk-journal.json` ذخیره می‌شود و اجرای دوباره از همان نقطه Resume می‌شود.

## تعارض‌های شناخته‌شده

### کاربر موجود در PasarGuard معتبرتر است

اگر کاربری را قبلاً مستقیماً در PasarGuard ساخته‌اید و UUID/حجم/انقضا/وضعیت جدیدش باید حفظ شود:

```bash
--prefer-target exact_username
```

در این حالت اطلاعات هدف مرجع باقی می‌ماند و فقط Group assignment برنامه هماهنگ می‌شود.

### گروه کاربر موجود با Plan متفاوت است

اگر UUID دقیقاً یکسان است و فقط Group ID باید با Plan هماهنگ شود:

```bash
--reassign-existing-groups
```

این گزینه UUID، حجم، انقضا یا وضعیت را تغییر نمی‌دهد.

### External link مرده است

یک External-only user فقط وقتی قابل Skip است که URL آن واقعاً HTTP 404 یا 410 برگرداند:

```bash
--skip-stale-external exact_username
```

این مسیر وارد Gateway نمی‌شود و لینک قدیمی آن بعد از Cutover پاسخ 404 می‌گیرد.

### نام کاربری کمتر از سه حرف

PasarGuard حداقل سه حرف می‌خواهد. ابزار به‌صورت قطعی `_3x` اضافه می‌کند؛ برای مثال `Ed` در پنل هدف `Ed_3x` می‌شود. این تغییر فقط نام مدیریتی است و Gateway لینک قدیمی را حفظ می‌کند.

## مرحله پنجم: Final-sync

در فاصله مهاجرت تا Cutover ممکن است مصرف، انقضا یا وضعیت کاربران در 3x-ui تغییر کند. درست قبل از Cutover اجرا کنید:

```bash
sudo pasarguard-bulk-migrate \
  --panel 'https://panel.example.com:8000' \
  --balance-groups 'standard,premium' \
  --ip-limit-policy device \
  --pin-first-group pilot_a \
  --pin-first-group pilot_b \
  --preflight-report /root/pasarguard-preflight.json \
  --final-sync
```

`PLAN_ID` همان Plan کامل باید وارد شود. Gateway فقط از Journal کامل و Final-sync شده ساخته می‌شود.

## مرحله ششم: ساخت Gateway

```bash
sudo pasarguard-gateway-build \
  --journal /root/pasarguard-bulk-journal.json \
  --old-host old-panel.example.com \
  --listen-port 2443 \
  --cert-file /path/to/fullchain.pem \
  --key-file /path/to/privkey.pem \
  --output-dir /root/pasarguard-gateway-test
```

ابتدا روی یک پورت آزمایشی کار کنید. فایل Map حاوی Tokenهاست و نباید چاپ یا منتشر شود.

فایل‌ها را در Nginx نصب و Syntax را بررسی کنید:

```bash
sudo install -d -o root -g root -m 700 /etc/nginx/pasarguard-gateway
sudo install -o root -g root -m 600 \
  /root/pasarguard-gateway-test/subscription-map.conf \
  /etc/nginx/pasarguard-gateway/subscription-map.conf
sudo install -o root -g root -m 600 \
  /root/pasarguard-gateway-test/pasarguard-subscription-gateway.conf \
  /etc/nginx/conf.d/pasarguard-subscription-gateway.conf
sudo nginx -t
sudo systemctl reload nginx
```

## مرحله هفتم: Verification تمام لینک‌ها

```bash
sudo pasarguard-gateway-verify \
  --journal /root/pasarguard-bulk-journal.json \
  --old-host old-panel.example.com \
  --connect-host 127.0.0.1 \
  --port 2443 \
  --limit 0
```

Verifier برای هر مسیر، Status و SHA-256 بدنه Gateway را با Subscription مستقیم PasarGuard مقایسه می‌کند. Cutover فقط وقتی انجام شود که خروجی نهایی این باشد:

```text
GATEWAY VERIFIED: ... subscription paths match PasarGuard exactly
```

## Cutover بدون تغییر لینک کاربران

Gateway باید در نهایت مالک همان Domain و Port قدیمی Subscription شود. روش آزادکردن پورت به معماری نصب شما بستگی دارد و ابزار آن را خودکار نمی‌کند.

قبل از Cutover:

- Backup معتبر داشته باشید؛
- Gateway روی پورت آزمایشی کامل Verify شده باشد؛
- سرویس مالک پورت قدیمی مشخص باشد؛
- Xray قدیمی و Node جدید را از یکدیگر تفکیک کرده باشید؛
- Command بازگشت آماده باشد.

بعد از انتقال پورت، Verification را روی پورت Production تکرار کنید.

## چرا کاربران هنوز در 3x-ui Online می‌شوند؟

Gateway فقط Subscription را منتقل می‌کند. اگر Xray قدیمی روشن باشد، کانفیگ‌های Cache‌شده قدیمی همچنان متصل می‌شوند و کاربران در 3x-ui Online دیده خواهند شد. این Dual-run برای دوره گذار طبیعی است.

پیشنهاد:

1. چند روز فرصت Refresh بدهید؛
2. Onlineهای هسته قدیمی را مانیتور کنید؛
3. سپس کاربران یا Inboundهای قدیمی را Disable کنید؛
4. در نهایت پنل و Xray قدیمی را بازنشسته کنید.

## مدیریت بعد از مهاجرت

برای سروری که مهاجرت و Gateway قبلاً روی آن اجرا شده، منوی تعاملی را باز کنید:

```bash
sudo pasarguard-manager
```

منو می‌تواند جدول بدون Token را نمایش دهد، Source/Target/Map و مشخصات اشتراک را Audit کند، تمدیدهای ثبت‌شده در 3x-ui را با PasarGuard تطبیق دهد، Snapshot ترافیک قدیمی بگیرد، آمادگی خاموشی را بسنجد، کاربر حذف‌شده مقصد را بازیابی کند و Mapها را اتمیک بازسازی کند.

فرمان‌های غیرتعاملی:

```bash
sudo pasarguard-manager list
sudo pasarguard-manager audit --problems
sudo pasarguard-manager snapshot
sudo pasarguard-manager readiness --quiet-hours 72 --stop-test-hours 72
```

### تطبیق تمدیدهای ثبت‌شده در 3x-ui

اگر در دوره گذار ربات یا اپراتور یک پلن را در 3x-ui تمدید کرده است، ابتدا همه Writeهای جدید مبدأ را متوقف کنید و Dry-run بگیرید:

```bash
sudo --preserve-env=PASARGUARD_API_KEY \
  pasarguard-manager entitlement-reconcile --workers 1
```

ابزار فقط کاربر Active مبدأ با تغییر واقعی وضعیت یا انقضا را تمدید تلقی می‌کند و سپس وضعیت، انقضا، Device limit و حجم آن دوره را تطبیق می‌دهد. شمارنده مصرف PasarGuard هرگز Reset نمی‌شود؛ برای پلن محدود، Limit مقصد طوری محاسبه می‌شود که حجم باقی‌مانده آن برابر دوره جاری 3x-ui باشد. گروه‌های PasarGuard همیشه دست‌نخورده می‌مانند، چون بعد از مهاجرت از داخل پنل مقصد مدیریت می‌شوند. این سیاست Customer-safe است و در Dual-run ممکن است کمی حجم اضافه به نفع کاربر بدهد، اما باعث قطع زودهنگام نمی‌شود.

کاربران غیرفعال مبدأ، کاربران حذف‌شده، تعارض UUID، هویت تغییرکرده، Journal قدیمی و کاربران `target-authoritative` فقط با `SKIP` گزارش می‌شوند. پس از بررسی تمام سطرهای `UPDATE`، همان Plan را با شناسه چاپ‌شده اعمال کنید:

```bash
sudo --preserve-env=PASARGUARD_API_KEY \
  pasarguard-manager entitlement-reconcile \
  --workers 1 --apply --plan-id 'PLAN_ID'
```

در هر شکست، تغییرات همان Batch و Journal به وضعیت قبلی Rollback می‌شوند. پس از این تطبیق یک‌باره، ربات تمدید باید مستقیماً PasarGuard را مرجع قرار دهد؛ Gateway فقط لینک قدیمی را نگه می‌دارد و موتور Sync دائمی نیست.

### مانیتور خصوصی Refreshهای Gateway

Gateway اولیه عمداً `access_log off` داشت. برای فعال‌کردن مانیتور بدون ثبت اطلاعات حساس ابتدا Dry-run و سپس Apply کنید:

```bash
sudo pasarguard-manager activity-enable
sudo pasarguard-manager activity-enable --apply
```

این عملیات فقط Config دارای Marker رسمی ابزار را تغییر می‌دهد، Backup می‌گیرد، `nginx -t` اجرا می‌کند و در شکست Rollback می‌شود. Log فقط زمان، Fingerprint مبهم کاربر، HTTP status و تعداد بایت پاسخ را نگه می‌دارد؛ IP، Token، URI و User-Agent ثبت نمی‌شوند.

### بازیابی کاربر حذف‌شده از PasarGuard

ابتدا وضعیت را تأیید کنید:

```bash
sudo pasarguard-manager audit --problems
sudo pasarguard-manager recover exact_username
```

اگر وضعیت `TARGET_MISSING` بود و Dry-run درست بود، `PLAN_ID` چاپ‌شده را وارد کنید:

```bash
sudo pasarguard-manager recover exact_username \
  --apply \
  --plan-id 'PLAN_ID_FROM_DRY_RUN' \
  --old-host 'old-panel.example.com' \
  --port 2096
```

بازیابی، Username آزاد و هویت مبدأ را بررسی می‌کند؛ همان UUID، گروه‌ها، حجم باقی‌مانده، انقضا، وضعیت و Device limit را می‌سازد؛ Subscription جدید را در Journal ثبت می‌کند؛ Map قدیمی را به مسیر جدید وصل می‌کند؛ Nginx را بررسی و Reload می‌کند؛ و پاسخ لینک قدیمی را با PasarGuard مقایسه می‌کند. در شکست، کاربر تازه، Journal و Map Rollback می‌شوند.

اگر کاربر HWID limit دارد، اتصال نهایی را با برنامه واقعی مثل Happ تست کنید. برای Verification خودکار می‌توان Device ID آزمایشی را موقتاً فقط در Environment همان Process قرار داد:

```bash
sudo env PASARGUARD_TEST_HWID='DEVICE_ID' \
  pasarguard-manager recover exact_username \
  --apply --plan-id 'PLAN_ID' \
  --old-host 'old-panel.example.com' --port 2096
```

اگر کاربر از دیتابیس زنده 3x-ui هم حذف شده، یک Backup معتبر را Read-only بدهید؛ کل دیتابیس Restore نمی‌شود:

```bash
sudo pasarguard-manager \
  --db /root/x-ui-before-pasarguard-migration.db \
  recover exact_username
```

بازیابی خودکار کاربران `target-authoritative` مسدود است، چون UUID مستقل مقصد در Journal ذخیره نشده و حدس‌زدن آن خطرناک است.

### معیار واقعی خاموش‌کردن 3x-ui

Refresh شدن Subscription به‌تنهایی کافی نیست. Manager شمارنده‌های `client_traffics` را در دو زمان مقایسه می‌کند:

```bash
sudo pasarguard-manager snapshot
# حداقل ۷۲ ساعت بعد
sudo pasarguard-manager readiness --quiet-hours 72
```

- `NOT READY`: مقصد/Mapping خراب است، Baseline کامل نشده یا ترافیک قدیمی رشد کرده؛
- `READY FOR STOP TEST`: ترافیک قدیمی در بازه تعیین‌شده رشد نکرده؛ سرویس را فقط Stop کنید؛
- `STOP TEST RUNNING`: سرویس خاموش است ولی دوره مشاهده کامل نشده؛
- `READY FOR UNINSTALL`: Quiet window و Stop-test هر دو موفق بوده‌اند.

این گزارش جای تست اتصال واقعی گوشی را نمی‌گیرد؛ Update Subscription و اتصال موفق با Happ همچنان Gate نهایی است.

## Rollback

اگر Gateway قبل از Cutover خطا داشت، پورت Production را تغییر ندهید.

اگر بعد از Cutover خطا رخ داد:

1. Nginx Gateway را از پورت قدیمی خارج کنید؛
2. سرویس Subscription قبلی را روی همان پورت برگردانید؛
3. `nginx -t` و وضعیت سرویس‌ها را بررسی کنید؛
4. از Journal و Backup محافظت کنید؛
5. قبل از تلاش مجدد علت را روی پورت آزمایشی رفع کنید.

ابزار هیچ کاربر یا Inbound مبدأ را خودکار حذف یا Detach نمی‌کند؛ بنابراین Rollback مرحله‌ای ممکن باقی می‌ماند.

## حذف ابزار

```bash
sudo ./uninstall.sh
```

Uninstaller فقط فایل‌های برنامه و Command wrapperها را حذف می‌کند. Journal، Backup دیتابیس، Certificate و تنظیمات Nginx عمداً باقی می‌مانند.
