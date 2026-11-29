# OWASP Top 10 Lite Scanner

A simple Python + Flask web app that scans a target URL for common
weaknesses across 7 OWASP Top 10 (2021) categories, and produces a
severity-rated report (High / Medium / Low / Info).

Built as a hands-on project during my 100 Days of Web Pentesting journey,
applying techniques learned from PortSwigger Web Security Academy labs
(access control, injection, authentication flaws) as automated checks.

## Checks implemented

| OWASP Category | Check |
|---|---|
| A01: Broken Access Control | Looks for exposed admin paths via `robots.txt` and a common path wordlist |
| A02: Cryptographic Failures | Checks for HTTP (non-HTTPS) and missing HSTS header |
| A03: Injection | Sends basic SQLi payloads and checks for database error signatures in the response |
| A03: Injection (blind, time-based) | Sends `SLEEP()`/`PG_SLEEP()`/`WAITFOR DELAY` payloads and compares response time against a baseline |
| A03: Injection (Cross-Site Scripting) | Reflects a unique `<script>` marker via common parameter names and checks if it comes back unescaped |
| A05: Security Misconfiguration | Checks for missing security headers (`X-Frame-Options`, `CSP`, etc.) and version-disclosing `Server` headers |
| A06: Vulnerable and Outdated Components | Detects common JS library version strings (jQuery, Bootstrap, Angular) in page source |
| A07: Authentication Failures | Sends repeated failed login attempts and checks whether any rate-limiting/lockout kicks in |
| A10: SSRF | Flags parameter names commonly associated with server-side URL fetching, for manual follow-up |
| A01: Broken Access Control (IDOR) | *(authenticated only)* Swaps the ID parameter on an account page (e.g. `/my-account?id=`) and checks whether another user's data is returned |

**Not covered** (require manual review or internal access): A04 Insecure
Design, A08 Software/Data Integrity Failures, A09 Logging/Monitoring
Failures.

## Setup

```bash
pip install -r requirements.txt --break-system-packages
```

### Option A — Web app (browser)

```bash
python3 app.py
```

Automatically opens http://127.0.0.1:5000 in your browser.

### Option B — Desktop app (native window)

```bash
python3 desktop_app.py
```

Opens a standalone Tkinter window — no browser needed. Same scanning
engine and same checks as the web version, just a native GUI instead.
If `tkinter` isn't already installed: `sudo apt install python3-tk`

## Usage

Enter a target URL and click "Run Scan". The report page shows each
finding with its OWASP category, severity, and the evidence that
triggered it. Click "Download PDF report" to save the results as a PDF.

### Authenticated scanning (IDOR check)

Most checks run against public, unauthenticated pages. To also test for
IDOR on a logged-in account page:

1. Log in to the target manually in your browser (or via Burp)
2. Copy your session cookie's name and value (e.g. from DevTools →
   Application → Cookies, or Burp's request headers)
3. Paste it into the "Session cookie" field as `name=value`
   (e.g. `session=wEIbCcwOVYUlJCat2xQqmI3CgCzr5JKi`)
4. Fill in "Account page path" (e.g. `/my-account`) and "ID parameter
   name" (e.g. `id`) — these match the vulnerable endpoint's own URL
   shape, found by browsing the app manually first
5. Run the scan — the IDOR check will try common usernames/IDs
   (`carlos`, `admin`, `1`, `2`, etc.) against that endpoint using your
   session, and flag it if a different user's data comes back

## ⚠️ Legal note

Only scan targets you own or have explicit written permission to test
(e.g. PortSwigger Web Security Academy labs, DVWA, OWASP Juice Shop
running locally, or an authorized bug bounty scope). Running this
against third-party websites without permission is illegal in most
jurisdictions.

## Why these checks specifically

Each check mirrors a technique practiced manually first with Burp Suite
before being automated here:
- The access control check automates the `robots.txt` / hidden-path
  discovery technique used in the "Unprotected admin functionality" labs.
- The injection check automates the basic SQLi detection used when
  first probing the `category` parameter in UNION-based SQLi labs.
- The auth failures check automates the rate-limit testing done manually
  against login endpoints during brute-force lab work.

## Possible next steps

- Add blind SQLi detection (timing-based, using response delay)
- Add CSRF token presence check
- Export report as PDF
- Add authenticated scanning (pass session cookie to check logged-in pages)
