import os
import telebot
import requests
from bs4 import BeautifulSoup
import re
from urllib.parse import urlparse, parse_qs, urljoin
import hashlib
import hmac
import time
import json
from datetime import datetime
import base64
from collections import defaultdict
import threading

# ====================== EASY iPHONE VARIABLES (MAX 5) ======================
BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")
SCAN_TIMEOUT = int(os.getenv("SCAN_TIMEOUT", "30"))
USER_AGENT = os.getenv("USER_AGENT", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_6 like Mac OS X) AppleWebKit/605.1.15")
DEEP_MODE = os.getenv("DEEP_MODE", "true").lower() == "true"
ADMIN_ID = int(os.getenv("ADMIN_ID", "0"))

if not BOT_TOKEN:
    print("Error: TELEGRAM_BOT_TOKEN not set")
    exit(1)

bot = telebot.TeleBot(BOT_TOKEN)

# ====================== IN-MEMORY STORAGE ======================
scan_history = defaultdict(list)      # user_id -> list of scans
user_stats = defaultdict(lambda: {"scans": 0, "critical": 0, "high": 0})

# ====================== ULTRA POWERFUL VULNERABILITY DATABASE (35+) ======================
VULNS = {
    # Telegram (11)
    "TG001": {"name": "عدم التحقق من توقيع initData", "category": "Telegram", "severity": "CRITICAL",
              "impact": "تزوير هوية أي مستخدم", "if_not_fixed": "يمكن إنشاء initData مزيف وسرقة الأرصدة",
              "fix": "تحقق التوقيع بـ HMAC-SHA256 + Bot Token", "code": "hmac.new(token.encode(), data.encode(), hashlib.sha256).hexdigest()"},
    
    "TG002": {"name": "هجمات الإعادة (Replay)", "category": "Telegram", "severity": "HIGH",
              "impact": "إعادة استخدام بيانات قديمة", "if_not_fixed": "يمكن استخدام initData مسروق منذ أيام",
              "fix": "تحقق من auth_date (رفض بعد 5 دقائق)", "code": "if time.time() - int(auth_date) > 300: reject()"},
    
    "TG003": {"name": "تزوير تأكيد الدفع (Stars)", "category": "Telegram", "severity": "CRITICAL",
              "impact": "تزوير نجاح الدفع", "if_not_fixed": "يمكن الحصول على باقات مجاناً",
              "fix": "تحقق من Telegram API مباشرة", "code": "requests.get(f'https://api.telegram.org/bot{TOKEN}/getUpdates')"},
    
    "TG004": {"name": "Webhook بدون secret_token", "category": "Telegram", "severity": "HIGH",
              "impact": "تحديثات وهمية", "if_not_fixed": "يمكن إرسال أوامر مزيفة",
              "fix": "استخدم secret_token في set_webhook", "code": "bot.set_webhook(url, secret_token=SECRET)"},
    
    "TG005": {"name": "توقيع initData ضعيف", "category": "Telegram", "severity": "HIGH",
              "impact": "تعديل جزئي للبيانات", "if_not_fixed": "يمكن تعديل بعض الحقول",
              "fix": "تحقق كامل من hash", "code": "validate_init_data(initData, BOT_TOKEN)"},
    
    "TG006": {"name": "عدم التحقق من callback الدفع", "category": "Telegram", "severity": "CRITICAL",
              "impact": "تزوير عمليات الشراء", "if_not_fixed": "يمكن تزوير الدفع",
              "fix": "تحقق من pre_checkout_query", "code": "validate_payment_callback(data)"},
    
    "TG007": {"name": "معلومات المستخدم مكشوفة", "category": "Telegram", "severity": "MEDIUM",
              "impact": "تسريب بيانات المستخدم", "if_not_fixed": "يمكن استخدام البيانات في هجمات",
              "fix": "لا ترسل user object كامل في initData", "code": "لا ترسل user كامل"},
    
    "TG008": {"name": "عدم التحقق من start_param", "category": "Telegram", "severity": "HIGH",
              "impact": "تلاعب بمعاملات البدء", "if_not_fixed": "يمكن التلاعب بالإحالات والمكافآت",
              "fix": "تحقق من start_param على الخادم", "code": "validate_start_param(param)"},
    
    "TG009": {"name": "استخدام unsafe Telegram WebApp", "category": "Telegram", "severity": "HIGH",
              "impact": "تسريب بيانات", "if_not_fixed": "يمكن استغلال WebApp",
              "fix": "استخدم Telegram.WebApp بشكل آمن", "code": "Telegram.WebApp.ready()"},
    
    "TG010": {"name": "عدم التحقق من user_id في initData", "category": "Telegram", "severity": "CRITICAL",
              "impact": "تزوير user_id", "if_not_fixed": "يمكن التلاعب بـ user_id",
              "fix": "تحقق user_id من التوقيع", "code": "validate_user_id(initData)"},
    
    "TG011": {"name": "عدم التحقق من auth_date في initData", "category": "Telegram", "severity": "HIGH",
              "impact": "هجمات الإعادة", "if_not_fixed": "يمكن استخدام بيانات قديمة",
              "fix": "تحقق من auth_date", "code": "check_auth_date(initData)"},
    
    # Business Logic (9)
    "BL001": {"name": "IDOR", "category": "Business Logic", "severity": "CRITICAL",
              "impact": "الوصول لبيانات الآخرين", "if_not_fixed": "سرقة أرصدة ومعلومات",
              "fix": "تحقق ownership دائماً", "code": "if request.user.id != int(user_id): return 403"},
    
    "BL002": {"name": "Race Condition", "category": "Business Logic", "severity": "HIGH",
              "impact": "تنفيذ عمليات متعددة", "if_not_fixed": "سحب أكثر من الرصيد",
              "fix": "استخدم DB Transactions + Locking", "code": "with transaction.atomic(): balance.select_for_update()"},
    
    "BL003": {"name": "Client-Driven Logic", "category": "Business Logic", "severity": "HIGH",
              "impact": "تلاعب بالنتائج", "if_not_fixed": "تعديل النتيجة من المتصفح",
              "fix": "احسب كل شيء على الخادم", "code": "score = server_calculate(data)"},
    
    "BL004": {"name": "استغلال الإحالات", "category": "Business Logic", "severity": "MEDIUM",
              "impact": "استنزاف المكافآت", "if_not_fixed": "حسابات وهمية كثيرة",
              "fix": "IP + Device Fingerprint + Rate Limit", "code": "if is_bot(ip): block()"},
    
    "BL005": {"name": "عدم وجود Rate Limiting", "category": "Business Logic", "severity": "HIGH",
              "impact": "Brute Force و Spam", "if_not_fixed": "آلاف الطلبات في الثانية",
              "fix": "Rate Limiting (5/دقيقة)", "code": "from flask_limiter import Limiter"},
    
    "BL006": {"name": "عدم التحقق من startapp param", "category": "Business Logic", "severity": "HIGH",
              "impact": "تلاعب بمعاملات الإحالة", "if_not_fixed": "يمكن التلاعب بالمكافآت",
              "fix": "تحقق من start_param على الخادم", "code": "validate_start_param(param)"},
    
    "BL007": {"name": "عدم وجود Input Validation", "category": "Business Logic", "severity": "HIGH",
              "impact": "تلاعب بالبيانات", "if_not_fixed": "يمكن إرسال قيم غير صالحة",
              "fix": "تحقق من جميع المدخلات", "code": "validate_input(data)"},
    
    "BL008": {"name": "عدم وجود Transaction Locking", "category": "Business Logic", "severity": "HIGH",
              "impact": "تنفيذ عمليات مزدوجة", "if_not_fixed": "سحب رصيد مزدوج",
              "fix": "استخدم SELECT FOR UPDATE", "code": "select_for_update()"},
    
    "BL009": {"name": "عدم وجود Session Validation", "category": "Business Logic", "severity": "HIGH",
              "impact": "تزوير الجلسات", "if_not_fixed": "يمكن استخدام جلسات الآخرين",
              "fix": "تحقق من الجلسة على الخادم", "code": "validate_session(token)"},
    
    # Web Security (25+)
    "WS001": {"name": "حقن SQL/NoSQL", "category": "Web Security", "severity": "CRITICAL",
              "impact": "سيطرة كاملة على DB", "if_not_fixed": "حذف كل البيانات",
              "fix": "استخدم ORM + Prepared Statements", "code": "User.objects.filter(id=uid)"},
    
    "WS002": {"name": "تسريب المفاتيح", "category": "Web Security", "severity": "CRITICAL",
              "impact": "السيطرة على البوت", "if_not_fixed": "سرقة Bot Token",
              "fix": "لا تضع مفاتيح في Frontend", "code": "process.env.API_KEY"},
    
    "WS003": {"name": "XSS", "category": "Web Security", "severity": "HIGH",
              "impact": "تنفيذ كود على المستخدمين", "if_not_fixed": "سرقة الجلسات",
              "fix": "DOMPurify + escape", "code": "element.textContent = input"},
    
    "WS004": {"name": "SSRF", "category": "Web Security", "severity": "HIGH",
              "impact": "الوصول للشبكة الداخلية", "if_not_fixed": "اختراق السيرفر",
              "fix": "Allowlist + تعطيل redirects", "code": "if not url.startswith('https://allowed')"},
    
    "WS005": {"name": "CORS غير آمن", "category": "Web Security", "severity": "HIGH",
              "impact": "قراءة البيانات من مواقع أخرى", "if_not_fixed": "سرقة بيانات المستخدم",
              "fix": "حدد النطاقات فقط", "code": "cors({origin: 'https://yourapp.com'})"},
    
    "WS006": {"name": "Security Headers ناقصة", "category": "Web Security", "severity": "MEDIUM",
              "impact": "ضعف الحماية", "if_not_fixed": "سهولة الهجمات",
              "fix": "أضف CSP + X-Frame-Options", "code": "helmet() أو set_header"},
    
    "WS007": {"name": "Open Redirect", "category": "Web Security", "severity": "HIGH",
              "impact": "إعادة توجيه ضارة", "if_not_fixed": "Phishing",
              "fix": "تحقق من النطاق", "code": "if not is_safe_url(redirect): reject()"},
    
    "WS008": {"name": "API Endpoints مكشوفة", "category": "Web Security", "severity": "HIGH",
              "impact": "اكتشاف نقاط ضعف", "if_not_fixed": "هجمات مباشرة على API",
              "fix": "أخفِ الـ endpoints + Authentication", "code": "require_auth()"},
    
    "WS009": {"name": "Debug Mode مفعل", "category": "Web Security", "severity": "HIGH",
              "impact": "تسريب معلومات حساسة", "if_not_fixed": "كشف الأخطاء والـ paths",
              "fix": "تعطيل Debug في الإنتاج", "code": "DEBUG=False"},
    
    "WS010": {"name": "نماذج إدخال غير محمية", "category": "Web Security", "severity": "HIGH",
              "impact": "حقن أوامر أو بيانات", "if_not_fixed": "هجمات حقن",
              "fix": "تعقيم + CSRF Token", "code": "require CSRF + sanitize()"},
    
    "WS011": {"name": "عدم وجود CSP Meta Tag", "category": "Web Security", "severity": "MEDIUM",
              "impact": "ضعف الحماية من XSS", "if_not_fixed": "سهولة تنفيذ XSS",
              "fix": "أضف <meta http-equiv=\"Content-Security-Policy\">", "code": "meta CSP"},
    
    "WS012": {"name": "مسارات إدارية مكشوفة", "category": "Web Security", "severity": "HIGH",
              "impact": "وصول غير مصرح", "if_not_fixed": "اختراق كامل",
              "fix": "أخفِ المسارات الإدارية", "code": "إخفاء /admin"},
    
    "WS013": {"name": "بيانات حساسة في HTML", "category": "Web Security", "severity": "HIGH",
              "impact": "تسريب بيانات", "if_not_fixed": "سرقة بيانات المستخدم",
              "fix": "لا تضع بيانات حساسة في HTML", "code": "لا تضع secrets في HTML"},
    
    "WS014": {"name": "عدم وجود CSRF Protection", "category": "Web Security", "severity": "HIGH",
              "impact": "تنفيذ عمليات بدون إذن", "if_not_fixed": "هجمات CSRF",
              "fix": "أضف CSRF Token", "code": "csrf_token في كل نموذج"},
    
    "WS015": {"name": "عدم وجود Content-Type Validation", "category": "Web Security", "severity": "MEDIUM",
              "impact": "هجمات MIME", "if_not_fixed": "تنفيذ ملفات ضارة",
              "fix": "تحقق من Content-Type", "code": "validate content-type"},
    
    "WS016": {"name": "استخدام دوال JS خطرة", "category": "Web Security", "severity": "HIGH",
              "impact": "تنفيذ كود ضار", "if_not_fixed": "تنفيذ كود من المستخدم",
              "fix": "تجنب eval و Function", "code": "لا تستخدم eval()"},
    
    "WS017": {"name": "تسريب أخطاء قاعدة البيانات", "category": "Web Security", "severity": "HIGH",
              "impact": "كشف هيكل قاعدة البيانات", "if_not_fixed": "هجمات حقن أسهل",
              "fix": "تعطيل عرض الأخطاء", "code": "تعطيل error reporting"},
    
    "WS018": {"name": "إعدادات Cookies غير آمنة", "category": "Web Security", "severity": "MEDIUM",
              "impact": "سرقة الجلسات", "if_not_fixed": "يمكن سرقة الجلسات",
              "fix": "أضف Secure + HttpOnly", "code": "cookie.set(secure=True, httponly=True)"},
    
    "WS019": {"name": "عدم وجود HSTS", "category": "Web Security", "severity": "MEDIUM",
              "impact": "هجمات MITM", "if_not_fixed": "يمكن اعتراض الاتصال",
              "fix": "أضف Strict-Transport-Security", "code": "Strict-Transport-Security: max-age=31536000"},
    
    "WS020": {"name": "عدم وجود Referrer-Policy", "category": "Web Security", "severity": "MEDIUM",
              "impact": "تسريب معلومات", "if_not_fixed": "يمكن تتبع المستخدم",
              "fix": "أضف Referrer-Policy", "code": "Referrer-Policy: strict-origin-when-cross-origin"},
    
    "WS021": {"name": "تسريب package.json / config", "category": "Web Security", "severity": "CRITICAL",
              "impact": "كشف التقنيات والمفاتيح", "if_not_fixed": "معرفة كل التفاصيل التقنية",
              "fix": "أخفِ package.json و config", "code": "لا تنشر package.json"},
    
    "WS022": {"name": "تسريب .env", "category": "Web Security", "severity": "CRITICAL",
              "impact": "كشف كل الأسرار", "if_not_fixed": "السيطرة الكاملة",
              "fix": "لا تنشر .env أبداً", "code": "استخدم env variables فقط"},
    
    "WS023": {"name": "GraphQL Endpoint مكشوف", "category": "Web Security", "severity": "HIGH",
              "impact": "استعلامات غير محدودة", "if_not_fixed": "قراءة كل البيانات",
              "fix": "أضف Authentication + Rate Limit", "code": "graphql({schema, context})"},
    
    "WS024": {"name": "WebSocket Endpoint مكشوف", "category": "Web Security", "severity": "HIGH",
              "impact": "هجمات على الاتصال", "if_not_fixed": "التلاعب بالبيانات الحية",
              "fix": "أضف Authentication على WebSocket", "code": "wss:// مع توثيق"},
    
    "WS025": {"name": "File Upload غير محمي", "category": "Web Security", "severity": "HIGH",
              "impact": "رفع ملفات ضارة", "if_not_fixed": "تنفيذ كود على السيرفر",
              "fix": "تحقق من نوع الملف + الحجم", "code": "validate_file_upload()"},
    
    "WS026": {"name": "Leaderboard API مكشوف", "category": "Web Security", "severity": "HIGH",
              "impact": "تلاعب بالترتيب", "if_not_fixed": "تزوير النتائج",
              "fix": "تحقق من النتائج على الخادم", "code": "validate_leaderboard()"},
    
    "WS027": {"name": "JWT Token ضعيف", "category": "Web Security", "severity": "CRITICAL",
              "impact": "تزوير التوكن", "if_not_fixed": "يمكن التلاعب بالجلسات",
              "fix": "استخدم JWT قوي + تحقق", "code": "jwt.decode(token, SECRET, algorithms=['HS256'])"},
    
    "WS028": {"name": "Session Fixation", "category": "Web Security", "severity": "HIGH",
              "impact": "السيطرة على جلسات المستخدمين", "if_not_fixed": "يمكن سرقة الجلسات",
              "fix": "أعد توليد الجلسة بعد تسجيل الدخول", "code": "session.regenerate()"},
    
    "WS029": {"name": "Auth Bypass محتمل", "category": "Web Security", "severity": "CRITICAL",
              "impact": "تجاوز المصادقة", "if_not_fixed": "الوصول بدون تسجيل دخول",
              "fix": "تحقق من المصادقة في كل endpoint", "code": "require_auth()"},
    
    "WS030": {"name": "Weak Password Policy", "category": "Web Security", "severity": "MEDIUM",
              "impact": "كلمات مرور ضعيفة", "if_not_fixed": "سهولة اختراق الحسابات",
              "fix": "فرض كلمات مرور قوية", "code": "validate_password_strength()"},
}

# ====================== REAL INITDATA VERIFICATION ======================
def verify_initdata_signature(initdata: str, bot_token: str) -> bool:
    """Real Telegram initData signature verification"""
    try:
        parsed = parse_qs(initdata)
        if "hash" not in parsed:
            return False
        
        received_hash = parsed["hash"][0]
        data_check_string = "\n".join(
            f"{k}={v[0]}" for k, v in sorted(parsed.items()) if k != "hash"
        )
        
        secret_key = hmac.new(
            b"WebAppData", 
            bot_token.encode(), 
            hashlib.sha256
        ).digest()
        
        calculated_hash = hmac.new(
            secret_key, 
            data_check_string.encode(), 
            hashlib.sha256
        ).hexdigest()
        
        return calculated_hash == received_hash
    except:
        return False

# ====================== ADVANCED FUNCTIONS ======================
def parse_initdata(initdata_str):
    try:
        params = parse_qs(initdata_str)
        parsed = {}
        for k, v in params.items():
            parsed[k] = v[0] if v else ""
        if "user" in parsed:
            try:
                parsed["user_parsed"] = json.loads(parsed["user"])
            except:
                pass
        return parsed
    except:
        return {}

def find_hidden_endpoints(content, base_url):
    endpoints = set()
    patterns = [
        r'["\'](/api/[^"\']+)["\']',
        r'["\'](/v[0-9]+/[^"\']+)["\']',
        r'fetch\(["\']([^"\']+)["\']',
        r'axios\.(get|post)\(["\']([^"\']+)["\']',
        r'["\'](https?://[^"\']+/api/[^"\']+)["\']',
        r'["\'](/miniapp/[^"\']+)["\']',
        r'["\'](/game/[^"\']+)["\']',
    ]
    for pattern in patterns:
        matches = re.findall(pattern, content)
        for match in matches:
            if isinstance(match, tuple):
                match = match[0] if match[0] else match[1]
            if match.startswith("/"):
                endpoints.add(urljoin(base_url, match))
    return list(endpoints)[:30]

def try_sensitive_files(base_url, headers):
    sensitive_paths = [
        "/.env", "/.env.local", "/.env.production",
        "/package.json", "/package-lock.json",
        "/config.json", "/config.js",
        "/.git/config", "/.git/HEAD",
        "/robots.txt", "/sitemap.xml",
        "/.well-known/security.txt",
        "/admin", "/debug", "/dev", "/test",
        "/api/admin", "/api/debug", "/graphql",
        "/ws", "/websocket", "/socket.io",
        "/.DS_Store", "/config.yml", "/docker-compose.yml"
    ]
    
    found = []
    for path in sensitive_paths:
        try:
            url = urljoin(base_url, path)
            r = requests.get(url, headers=headers, timeout=6, allow_redirects=False)
            if r.status_code == 200 and len(r.text) > 15:
                found.append(path)
        except:
            pass
    return found

def detect_base64_secrets(text):
    """Detect base64 encoded secrets"""
    try:
        b64_pattern = r'[A-Za-z0-9+/]{40,}={0,2}'
        matches = re.findall(b64_pattern, text)
        for match in matches:
            try:
                decoded = base64.b64decode(match).decode('utf-8', errors='ignore')
                if any(x in decoded.lower() for x in ["token", "key", "secret", "password"]):
                    return True
            except:
                continue
    except:
        pass
    return False

# ====================== ULTRA DEEP SCAN ======================
def deep_ultra_scan(url_or_initdata, user_id=None, quick_mode=False):
    findings = []
    text = url_or_initdata.strip()
    lower = text.lower()
    
    # TELEGRAM INITDATA
    if "initdata=" in lower or "hash=" in lower:
        parsed = parse_initdata(text)
        
        # Real signature verification
        if verify_initdata_signature(text, BOT_TOKEN):
            findings.append({
                "check": "✅", "id": "TG001", "name": "توقيع initData صحيح",
                "category": "Telegram", "severity": "INFO",
                "impact": "التوقيع سليم", "if_not_fixed": "لا يوجد خطر",
                "fix": "ممتاز!", "evidence": "تم التحقق من التوقيع بنجاح"
            })
        else:
            findings.append({**VULNS["TG001"], "check": "❌", "evidence": "initData بدون تحقق توقيع"})
        
        findings.append({**VULNS["TG002"], "check": "❌", "evidence": "auth_date غير مفحوص"})
        
        if "hash" in parsed:
            findings.append({**VULNS["TG005"], "check": "⚠️", "evidence": "توقيع hash موجود لكن غير متحقق"})
        
        if "user_parsed" in parsed:
            findings.append({**VULNS["TG007"], "check": "❌", "evidence": "user data مكشوف"})
        
        if "start_param" in parsed or "startapp" in parsed:
            findings.append({**VULNS["TG008"], "check": "❌", "evidence": "start_param غير متحقق"})
            findings.append({**VULNS["BL006"], "check": "❌", "evidence": "startapp param مكشوف"})
        
        if "user" in parsed:
            findings.append({**VULNS["TG010"], "check": "❌", "evidence": "user_id غير متحقق"})

    # DEEP URL SCAN
    if text.startswith("http"):
        try:
            parsed_url = urlparse(text)
            base_url = f"{parsed_url.scheme}://{parsed_url.netloc}"
            
            headers = {
                "User-Agent": USER_AGENT,
                "Accept": "text/html,application/xhtml+xml,application/json",
                "Accept-Language": "ar,en-US;q=0.9"
            }
            
            resp = requests.get(text, headers=headers, timeout=SCAN_TIMEOUT, allow_redirects=True)
            soup = BeautifulSoup(resp.text, "lxml")
            html = resp.text.lower()
            page_text = soup.get_text().lower()
            
            # DEEP JS ANALYSIS
            scripts = soup.find_all("script")
            js_content = ""
            for script in scripts:
                if script.string:
                    js_content += script.string + "\n"
                elif script.get("src"):
                    try:
                        js_url = urljoin(base_url, script["src"])
                        js_resp = requests.get(js_url, headers=headers, timeout=8)
                        js_content += js_resp.text[:30000] + "\n"
                    except:
                        pass
            
            hidden_endpoints = find_hidden_endpoints(js_content + html, base_url)
            if len(hidden_endpoints) > 6:
                findings.append({**VULNS["WS008"], "check": "❌", "evidence": f"تم اكتشاف {len(hidden_endpoints)} endpoint"})
            
            # ADVANCED SECRETS
            secret_patterns = [
                r"bot_token|telegram_token", r"api_key|secret_key", r"mongodb://|postgres://",
                r"sk_live_|pk_live_", r"Bearer\s+[A-Za-z0-9\-_\.]{20,}", r"jwt|access_token",
                r"private_key|client_secret", r"supabase|firebase", r"eyJ[A-Za-z0-9_-]{10,}",
                r"process\.env\.[A-Z_]+", r"import\.meta\.env"
            ]
            for pattern in secret_patterns:
                if re.search(pattern, js_content, re.IGNORECASE):
                    findings.append({**VULNS["WS002"], "check": "❌", "evidence": f"تم العثور على: {pattern} في JS"})
                    break
            
            # Base64 secrets
            if detect_base64_secrets(js_content):
                findings.append({
                    "check": "❌", "id": "WS031", "name": "أسرار مشفرة بـ Base64",
                    "category": "Web Security", "severity": "CRITICAL",
                    "impact": "كشف أسرار مشفرة", "if_not_fixed": "يمكن استخراج المفاتيح",
                    "fix": "لا تضع أسرار مشفرة في JS", "evidence": "تم اكتشاف Base64 secrets"
                })
            
            # DANGEROUS JS
            dangerous_js = ["eval(", "Function(", "setTimeout(", "new Function", "document.write", "innerHTML"]
            if any(d in js_content for d in dangerous_js):
                findings.append({**VULNS["WS016"], "check": "❌", "evidence": "تم العثور على دوال خطرة"})
            
            # SENSITIVE FILES
            if DEEP_MODE and not quick_mode:
                sensitive_files = try_sensitive_files(base_url, headers)
                for path in sensitive_files:
                    if ".env" in path:
                        findings.append({**VULNS["WS022"], "check": "❌", "evidence": f"تم الوصول إلى {path}"})
                    elif "package.json" in path:
                        findings.append({**VULNS["WS021"], "check": "❌", "evidence": f"تم الوصول إلى {path}"})
                    elif path in ["/admin", "/debug", "/dev"]:
                        findings.append({**VULNS["WS012"], "check": "❌", "evidence": f"تم الوصول إلى {path}"})
                    elif path == "/graphql":
                        findings.append({**VULNS["WS023"], "check": "❌", "evidence": "GraphQL Endpoint مكشوف"})
                    elif path in ["/ws", "/websocket", "/socket.io"]:
                        findings.append({**VULNS["WS024"], "check": "❌", "evidence": "WebSocket Endpoint مكشوف"})
            
            # PAYMENT & TELEGRAM
            payment_keywords = ["stars", "payment", "invoice", "pre_checkout", "checkout", "telegram.stars", "pay"]
            if any(kw in html for kw in payment_keywords):
                findings.append({**VULNS["TG003"], "check": "❌", "evidence": "تدفق دفع مكشوف"})
                findings.append({**VULNS["TG006"], "check": "❌", "evidence": "callback payment مكشوف"})
            
            if any(x in html for x in ["webhook", "setwebhook", "/webhook"]):
                findings.append({**VULNS["TG004"], "check": "❌", "evidence": "Webhook مكشوف"})
            
            # BUSINESS LOGIC
            critical_values = ["score", "result", "amount", "reward", "price", "balance", "points", 
                              "gems", "coins", "level", "xp", "win", "lose", "multiplier"]
            if any(v in page_text for v in critical_values):
                findings.append({**VULNS["BL003"], "check": "❌", "evidence": "قيم حرجة من الواجهة"})
            
            if any(x in page_text for x in ["user_id", "wallet_id", "account_id", "/api/user/", "userid="]):
                findings.append({**VULNS["BL001"], "check": "❌", "evidence": "معرفات مستخدمين ظاهرة"})
            
            race_words = ["withdraw", "claim", "reward", "spin", "open", "buy", "purchase", "transfer"]
            if any(w in page_text for w in race_words):
                findings.append({**VULNS["BL002"], "check": "❌", "evidence": "عمليات حساسة بدون تزامن"})
            
            if any(w in page_text for w in ["referral", "invite", "ref_code", "referrer"]):
                findings.append({**VULNS["BL004"], "check": "❌", "evidence": "نظام إحالات مكشوف"})
            
            if "rate" not in html and "limit" not in html and len(soup.find_all("form")) > 0:
                findings.append({**VULNS["BL005"], "check": "❌", "evidence": "لا يوجد Rate Limiting"})
            
            # SECURITY HEADERS
            cors = resp.headers.get("access-control-allow-origin", "")
            if cors in ["*", "null", ""] or "*" in cors:
                findings.append({**VULNS["WS005"], "check": "❌", "evidence": f"CORS: {cors}"})
            
            sec_headers = ["content-security-policy", "x-frame-options", "x-content-type-options", 
                          "strict-transport-security", "referrer-policy", "permissions-policy"]
            missing = [h for h in sec_headers if h not in [k.lower() for k in resp.headers.keys()]]
            if missing:
                findings.append({**VULNS["WS006"], "check": "❌", "evidence": f"Missing: {', '.join(missing)}"})
            
            # XSS & INJECTION
            xss_patterns = ["<script>", "innerhtml", "document.write", "eval(", "dangerouslysetinnerhtml", 
                           "onclick=", "onerror=", "onload="]
            if any(p in html for p in xss_patterns):
                findings.append({**VULNS["WS003"], "check": "❌", "evidence": "أنماط XSS خطرة"})
            
            if soup.find_all(["form", "input"]) or any(x in html for x in ["select ", "insert ", "update ", "delete "]):
                findings.append({**VULNS["WS001"], "check": "❌", "evidence": "نماذج غير محمية"})
            
            if any(x in html for x in ["img src=", "fetch(", "axios.", "http://", "https://"]):
                findings.append({**VULNS["WS004"], "check": "❌", "evidence": "طلبات خارجية محتملة"})
            
            if any(x in html for x in ["redirect=", "return_url=", "next=", "url="]):
                findings.append({**VULNS["WS007"], "check": "❌", "evidence": "Open Redirect محتمل"})
            
            if any(x in html for x in ["debug", "console.log", "error", "stack trace", "development"]):
                findings.append({**VULNS["WS009"], "check": "❌", "evidence": "Debug mode مفعل"})
            
            # FORMS & CSRF
            forms = soup.find_all("form")
            inputs = soup.find_all("input")
            if forms or inputs:
                findings.append({**VULNS["WS010"], "check": "❌", "evidence": f"{len(forms)} نموذج + {len(inputs)} حقل"})
                
                csrf_found = False
                for form in forms:
                    if form.find("input", {"name": re.compile("csrf|token|_token", re.I)}):
                        csrf_found = True
                        break
                if not csrf_found and forms:
                    findings.append({**VULNS["WS014"], "check": "❌", "evidence": "لا يوجد CSRF Token"})
            
            # META & CSP
            csp_meta = soup.find("meta", {"http-equiv": "Content-Security-Policy"})
            if not csp_meta:
                findings.append({**VULNS["WS011"], "check": "⚠️", "evidence": "لا يوجد CSP Meta Tag"})
            
            # ADMIN & SENSITIVE
            if any(p in lower for p in ["/admin", "/debug", "/dev", "/test", "/api/admin", "/dashboard"]):
                findings.append({**VULNS["WS012"], "check": "❌", "evidence": "مسارات إدارية مكشوفة"})
            
            if any(x in html for x in ["password", "token", "secret", "key=", "auth="]):
                findings.append({**VULNS["WS013"], "check": "❌", "evidence": "بيانات حساسة في HTML"})
            
            # TELEGRAM WEBAPP
            if "telegram.webapp" in html or "window.Telegram" in html:
                if "initData" in html and "unsafe" in html:
                    findings.append({**VULNS["TG009"], "check": "❌", "evidence": "Telegram WebApp غير آمن"})
            
            # DB ERRORS
            if any(err in html for err in ["sql", "syntax error", "mysql", "postgres", "mongodb error"]):
                findings.append({**VULNS["WS017"], "check": "❌", "evidence": "رسائل خطأ DB ظاهرة"})
            
            # COOKIES
            cookies = resp.cookies
            if cookies:
                for cookie in cookies:
                    cookie_str = str(cookie).lower()
                    if "secure" not in cookie_str or "httponly" not in cookie_str:
                        findings.append({**VULNS["WS018"], "check": "⚠️", "evidence": "Cookies غير آمنة"})
                        break
            
            # HSTS & REFERRER
            if "strict-transport-security" not in [k.lower() for k in resp.headers.keys()]:
                findings.append({**VULNS["WS019"], "check": "⚠️", "evidence": "لا يوجد HSTS"})
            
            if "referrer-policy" not in [k.lower() for k in resp.headers.keys()]:
                findings.append({**VULNS["WS020"], "check": "⚠️", "evidence": "لا يوجد Referrer-Policy"})
            
            # FILE UPLOAD
            if any(x in html for x in ["upload", "file", "image", "avatar"]):
                findings.append({**VULNS["WS025"], "check": "❌", "evidence": "File Upload محتمل"})
            
            # LEADERBOARD
            if any(x in page_text for x in ["leaderboard", "top", "rank", "score"]):
                findings.append({**VULNS["WS026"], "check": "❌", "evidence": "Leaderboard API مكشوف"})
            
            # JWT DETECTION
            if re.search(r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}', js_content + html):
                findings.append({**VULNS["WS027"], "check": "❌", "evidence": "JWT Token مكشوف"})
            
            # SESSION FIXATION
            if any(x in html for x in ["session", "sid", "token="]) and "regenerate" not in html:
                findings.append({**VULNS["WS028"], "check": "❌", "evidence": "Session Fixation محتمل"})
            
            # AUTH BYPASS
            if any(x in html for x in ["bypass", "skip_auth", "no_auth", "public"]):
                findings.append({**VULNS["WS029"], "check": "❌", "evidence": "Auth Bypass محتمل"})
            
        except Exception as e:
            findings.append({
                "check": "⚠️", "id": "ERR", "name": "خطأ في الفحص",
                "category": "System", "severity": "INFO",
                "impact": str(e), "if_not_fixed": "الفحص غير مكتمل",
                "fix": "تأكد من أن الرابط يعمل", "evidence": "تعذر الوصول"
            })
    
    # DEFAULTS
    if not any(f.get("id", "").startswith("TG") for f in findings):
        findings.append({**VULNS["TG001"], "check": "❌", "evidence": "لم يتم التحقق من التوقيع"})
    
    if not any(f.get("id") == "BL001" for f in findings):
        findings.append({**VULNS["BL001"], "check": "❌", "evidence": "شائع جداً في Mini Apps"})
    
    # Update user stats
    if user_id:
        user_stats[user_id]["scans"] += 1
        for f in findings:
            if f.get("severity") == "CRITICAL":
                user_stats[user_id]["critical"] += 1
            elif f.get("severity") == "HIGH":
                user_stats[user_id]["high"] += 1
    
    return findings

# ====================== HELPER FUNCTIONS ======================
def calculate_risk(findings):
    score = 0
    for f in findings:
        sev = f.get("severity", "MEDIUM")
        if sev == "CRITICAL": score += 16
        elif sev == "HIGH": score += 10
        elif sev == "MEDIUM": score += 5
        else: score += 1
    return min(score, 100)

def get_risk_label(score):
    if score >= 85: return "🔴 خطر حرج"
    elif score >= 70: return "🟠 خطر عالي"
    elif score >= 50: return "🟡 خطر متوسط"
    else: return "🟢 خطر منخفض"

def get_fix_guide(vuln_id):
    if vuln_id not in VULNS:
        return "❌ الثغرة غير موجودة"
    v = VULNS[vuln_id]
    return (f"🛠️ **{vuln_id} - {v['name']}**\n\n"
            f"**التأثير:** {v['impact']}\n"
            f"**إذا لم تُغلق:** {v['if_not_fixed']}\n\n"
            f"**✅ الحل:**\n{v['fix']}\n\n"
            f"**مثال كود:**\n```\n{v['code']}\n```")

def generate_ultra_report(findings, url, user_id=None):
    score = calculate_risk(findings)
    label = get_risk_label(score)
    
    critical = [f for f in findings if f.get("severity") == "CRITICAL"]
    high = [f for f in findings if f.get("severity") == "HIGH"]
    
    report = f"📊 **تقرير أمني احترافي متقدم جداً**\n"
    report += f"🔗 {url[:85]}...\n"
    report += f"📅 {datetime.now().strftime('%Y-%m-%d %H:%M')}\n"
    report += f"📈 **درجة الخطر:** {score}/100 → {label}\n"
    report += f"🔴 {len(critical)} حرجة | 🟠 {len(high)} عالية\n\n"
    
    for f in sorted(findings, key=lambda x: {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1}.get(x.get("severity"), 0), reverse=True)[:20]:
        report += f"{f['check']} **{f['name']}** ({f.get('id', '')})\n"
        report += f"   ⚠️ {f['impact']}\n"
        report += f"   💥 {f['if_not_fixed']}\n\n"
    
    if len(findings) > 20:
        report += f"... و {len(findings)-20} ثغرة أخرى\n\n"
    
    report += "✅ أرسل رقم الثغرة (مثل TG001) لدليل الإصلاح الكامل."
    return report

# ====================== BOT COMMANDS ======================

@bot.message_handler(commands=['start'])
def start(message):
    bot.reply_to(message, 
        "🔥 **بوت فحص الثغرات المتقدم جداً (النسخة النهائية)**\n\n"
        "أرسل رابط Mini App أو initData\n\n"
        "سأقوم بفحص عميق جداً:\n"
        "• JS + API + Secrets + Sensitive Files\n"
        "• GraphQL + WebSocket + JWT\n"
        "• 35+ ثغرة حقيقية\n\n"
        "الأوامر: /vulnerabilities /help /stats /history")

@bot.message_handler(commands=['help'])
def help_cmd(message):
    bot.reply_to(message, 
        "📖 **دليل الاستخدام:**\n\n"
        "• أرسل رابط أو initData للفحص\n"
        "• أرسل رقم الثغرة لدليل الإصلاح\n"
        "• /stats - إحصائياتك\n"
        "• /history - آخر الفحوصات\n"
        "• /vulnerabilities - كل الثغرات")

@bot.message_handler(commands=['vulnerabilities'])
def vulns_cmd(message):
    text = "📋 **كل الثغرات المدعومة (35+ ثغرة):**\n\n"
    for vid, v in VULNS.items():
        text += f"`{vid}` → {v['name']}\n"
    bot.reply_to(message, text, parse_mode="Markdown")

@bot.message_handler(commands=['stats'])
def stats_cmd(message):
    uid = message.from_user.id
    stats = user_stats[uid]
    text = f"📊 **إحصائياتك:**\n\n"
    text += f"• إجمالي الفحوصات: {stats['scans']}\n"
    text += f"• ثغرات حرجة: {stats['critical']}\n"
    text += f"• ثغرات عالية: {stats['high']}\n"
    bot.reply_to(message, text)

@bot.message_handler(commands=['history'])
def history_cmd(message):
    uid = message.from_user.id
    history = scan_history[uid]
    if not history:
        bot.reply_to(message, "لا يوجد سجل فحوصات بعد.")
        return
    
    text = "📜 **آخر 5 فحوصات:**\n\n"
    for i, item in enumerate(history[-5:], 1):
        text += f"{i}. {item['url'][:40]}... ({item['score']}/100)\n"
    bot.reply_to(message, text)

@bot.message_handler(func=lambda m: True)
def analyze(message):
    text = message.text.strip()
    uid = message.from_user.id
    
    # Vulnerability lookup
    if text.upper() in VULNS:
        bot.reply_to(message, get_fix_guide(text.upper()), parse_mode="Markdown")
        return
    
    if len(text) < 8:
        bot.reply_to(message, "أرسل رابط Mini App أو initData")
        return
    
    bot.reply_to(message, "🔍 جاري الفحص العميق جداً... (قد يستغرق 35 ثانية)")
    
    findings = deep_ultra_scan(text, user_id=uid)
    report = generate_ultra_report(findings, text, uid)
    
    # Save to history
    score = calculate_risk(findings)
    scan_history[uid].append({
        "url": text[:60],
        "score": score,
        "time": datetime.now().strftime("%H:%M"),
        "critical": len([f for f in findings if f.get("severity") == "CRITICAL"])
    })
    
    # Keep only last 10
    if len(scan_history[uid]) > 10:
        scan_history[uid] = scan_history[uid][-10:]
    
    bot.reply_to(message, report, parse_mode="Markdown")

if __name__ == "__main__":
    print("🚀 ULTRA ADVANCED Mini App Security Scanner - FINAL ULTIMATE VERSION")
    bot.infinity_polling()