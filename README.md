# Telegram Mini App Security Scanner (`tma-security-scanner`)

An automated Application Security (**AppSec**) auditing bot in **Python** built specifically to inspect **Telegram Mini Apps (WebApps)** and `initData` payloads across **36+ vulnerability checks**, generating `0–100` severity scores and actionable code-level remediation guides.

> **Documentation:** English (below) · [الدليل الكامل بالعربية (Arabic Docs)](docs/README_AR.md)

---

## Overview & Capabilities

Telegram Mini Apps frequently expose subtle attack surfaces where standard web scanners miss Telegram-specific trust boundaries (such as unverified `WebApp.initData` signatures, replayable auth payloads, forged Telegram Stars payment callbacks, or client-trusted `start_param` values).

`tma-security-scanner` performs static and dynamic HTTP/JS bundle inspection directly from a target URL or raw `initData` string:

- **36+ Targeted Security Rules across 3 Domains:**
  - **Telegram WebApp Trust Boundary (`TG001–TG010`):** Missing or weak HMAC-SHA256 `initData` verification, missing `auth_date` replay windows, unverified Telegram Stars payment callbacks, webhook `secret_token` omissions, unsafe client `user_id` / `start_param` trust, and exposed PII.
  - **Business Logic & State Integrity (`BL001–BL008`):** Insecure Direct Object References (IDOR), balance/reward race conditions, client-driven reward calculation, referral abuse vectors, missing rate limiting, and unlocked concurrent transactions.
  - **Web, Bundle & API Surface (`WS001–WS026`):** Leaked secrets/API keys in client JavaScript bundles, exposed `.env` / `package.json` / admin / GraphQL / WebSocket endpoints, permissive CORS, missing CSP/HSTS/Referrer-Policy headers, SSRF/XSS/injection sinks, and verbose DB error leaks.
- **Quantitative Risk Scoring (`0–100`):** Aggregates findings by severity tier (Critical / High / Medium / Low) into a concise executive risk report.
- **Built-in Remediation Playbooks:** Querying any rule ID (e.g., `TG001`, `BL002`, `WS002`) returns concrete server-side fix patterns and reference validation snippets.

---

## Audit Rule Matrix

| Category | Rule IDs | Representative Checks |
| :--- | :---: | :--- |
| **Telegram WebApp Security** | `TG001` – `TG010` | `initData` HMAC signature check, `auth_date` replay protection, Stars payment callback verification, webhook `secret_token` |
| **Business Logic & Abuse** | `BL001` – `BL008` | IDOR, reward/withdrawal race conditions, client-authoritative game/shop state, missing rate limits & transaction locks |
| **Web & API Hardening** | `WS001` – `WS026` | JS bundle secret scanning, exposed `.env`/GraphQL/admin routes, CORS misconfigurations, CSP/HSTS headers, XSS/SQLi/NoSQLi indicators |

---

## Quick Start

```bash
git clone https://github.com/ilyesguers/tma-security-scanner.git
cd tma-security-scanner

python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt

export TELEGRAM_BOT_TOKEN="your_bot_token"
python bot.py
```

### Configuration Variables

| Variable | Required | Default | Description |
| :--- | :---: | :---: | :--- |
| `TELEGRAM_BOT_TOKEN` | Yes | — | Telegram Bot token from `@BotFather` |
| `SCAN_TIMEOUT` | No | `28` | Per-target HTTP & JS bundle inspection timeout (seconds) |
| `DEEP_MODE` | No | `true` | Enables deep JavaScript endpoint & secret extraction |
| `USER_AGENT` | No | Mobile WebView UA | HTTP `User-Agent` header sent during Mini App probing |

### Interactive Commands

- `/start` / `/help` — Launch scanner overview and usage guide
- `/vulnerabilities` — List all supported `TG*`, `BL*`, and `WS*` rule definitions
- **Send a Mini App HTTPS URL** — Execute a full multi-layer security scan and receive a `0–100` risk report
- **Send a raw `initData` query string** — Audit signature parameters, timestamp freshness, and replay exposure
- **Send a Rule ID (e.g. `TG001`)** — Retrieve the vulnerability explanation and server-side remediation snippet

> **Responsible Use:** Only scan Mini Apps and endpoints that you own or have explicit authorization to test.
