# 🔥 Telegram Mini App Security Scanner Bot

**أقوى بوت فحص ثغرات لـ Telegram Mini Apps**

بوت متكامل يقوم بفحص عميق جداً لمواقع Mini Apps ويكتشف **30+ ثغرة** حقيقية بطريقة ذكية.

## ✨ المميزات

- **فحص عميق جداً** (JS + API Endpoints + Secrets + Sensitive Files)
- **30+ ثغرة** مدعومة (Telegram + Business Logic + Web Security)
- **درجة خطر دقيقة** (0-100)
- **دليل إصلاح كامل** + كود جاهز لكل ثغرة
- **متغيرات سهلة جداً** (يمكن استخراجها من iPhone)
- **يدعم Railway** بشكل كامل

## 🚀 التشغيل السريع على Railway

1. أنشئ مشروع جديد على Railway
2. أضف المتغيرات التالية:
   ```
   TELEGRAM_BOT_TOKEN=your_bot_token_here
   SCAN_TIMEOUT=28
   USER_AGENT=Mozilla/5.0 (iPhone; CPU iPhone OS 17_6 like Mac OS X) AppleWebKit/605.1.15
   DEEP_MODE=true
   ```
3. ارفع الكود
4. البوت جاهز!

## 📋 الأوامر

| الأمر                | الوصف                              |
|---------------------|------------------------------------|
| `/start`            | بدء البوت                          |
| `/help`             | المساعدة                           |
| `/vulnerabilities`  | عرض كل الثغرات المدعومة            |
| أرسل رابط            | فحص شامل للرابط                    |
| أرسل initData       | فحص initData                       |
| أرسل رقم الثغرة     | الحصول على دليل الإصلاح            |

## 🔧 المتغيرات (سهلة الاستخراج من iPhone)

| المتغير              | مطلوب     | القيمة الافتراضية                  | الوصف                     |
|----------------------|-----------|------------------------------------|---------------------------|
| `TELEGRAM_BOT_TOKEN` | نعم       | -                                  | توكن البوت               |
| `SCAN_TIMEOUT`       | لا        | `28`                               | مهلة الفحص (ثواني)        |
| `USER_AGENT`         | لا        | iPhone User Agent                  | User Agent للفحص         |
| `DEEP_MODE`          | لا        | `true`                             | تفعيل الفحص العميق       |

## 🛡️ الثغرات المدعومة (30+)

### Telegram Specific (10)
- TG001: عدم التحقق من توقيع initData
- TG002: هجمات الإعادة (Replay)
- TG003: تزوير تأكيد الدفع (Stars)
- TG004: Webhook بدون secret_token
- TG005: توقيع initData ضعيف
- TG006: عدم التحقق من callback الدفع
- TG007: معلومات المستخدم مكشوفة
- TG008: عدم التحقق من start_param
- TG009: استخدام unsafe Telegram WebApp
- TG010: عدم التحقق من user_id في initData

### Business Logic (8)
- BL001: IDOR
- BL002: Race Condition
- BL003: Client-Driven Logic
- BL004: استغلال الإحالات
- BL005: عدم وجود Rate Limiting
- BL006: عدم التحقق من startapp param
- BL007: عدم وجود Input Validation
- BL008: عدم وجود Transaction Locking

### Web Security (20+)
- WS001: حقن SQL/NoSQL
- WS002: تسريب المفاتيح
- WS003: XSS
- WS004: SSRF
- WS005: CORS غير آمن
- WS006: Security Headers ناقصة
- WS007: Open Redirect
- WS008: API Endpoints مكشوفة
- WS009: Debug Mode مفعل
- WS010: نماذج إدخال غير محمية
- WS011: عدم وجود CSP Meta Tag
- WS012: مسارات إدارية مكشوفة
- WS013: بيانات حساسة في HTML
- WS014: عدم وجود CSRF Protection
- WS015: عدم وجود Content-Type Validation
- WS016: استخدام دوال JS خطرة
- WS017: تسريب أخطاء قاعدة البيانات
- WS018: إعدادات Cookies غير آمنة
- WS019: عدم وجود HSTS
- WS020: عدم وجود Referrer-Policy
- WS021: تسريب package.json / config
- WS022: تسريب .env
- WS023: GraphQL Endpoint مكشوف
- WS024: WebSocket Endpoint مكشوف
- WS025: File Upload غير محمي
- WS026: Leaderboard API مكشوف

## 📊 مثال على التقرير

```
📊 تقرير أمني احترافي متقدم جداً
🔗 https://example.com/miniapp
📅 2026-08-03 21:45
📈 درجة الخطر: 87/100 → 🔴 خطر حرج
🔴 8 حرجة | 🟠 12 عالية

❌ عدم التحقق من توقيع initData (TG001)
   ⚠️ تزوير هوية أي مستخدم
   💥 يمكن إنشاء initData مزيف وسرقة الأرصدة

...
```

## 🛠️ كيفية إضافة ثغرة جديدة

1. أضف الثغرة في قاموس `VULNS`
2. أضف منطق الكشف في `deep_ultra_scan()`
3. أعد تشغيل البوت

## 📝 ملاحظات

- البوت يعمل بشكل ممتاز على **Railway**
- يدعم iPhone بشكل كامل
- يمكن استخدامه كـ Webhook أو Polling
- جاهز للإنتاج

---

**تم تطوير هذا البوت ليكون الأقوى في فحص ثغرات Telegram Mini Apps**
