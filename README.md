# 🔐 SecureAuth – Secure Login System

A Flask-based authentication system demonstrating modern security practices.

## Features
- **Argon2id** password hashing (salted, auto-rehash)
- Strong password policy + live strength meter
- **Account lockout** (5 failed attempts → 15 min) and **rate limiting**
- **TOTP multi-factor authentication** (Google/Microsoft Authenticator)
- **CSRF protection** on every form
- Secure sessions (HttpOnly, SameSite) with 15-min inactivity timeout
- Security headers (CSP, X-Frame-Options, nosniff, Referrer-Policy)
- SQL injection prevention via parameterised queries
- Generic error messages + timing equalisation (no user enumeration)
- Audit log of security events

## Tech stack
Python, Flask, SQLite, argon2-cffi, pyotp, Flask-WTF, Flask-Limiter

## Run locally
```bash
python -m venv venv
venv\Scripts\activate        # Windows
# source venv/bin/activate   # macOS/Linux
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000 in Chrome.

## Security testing
Tested with OWASP ZAP / Burp Suite (add your findings here).

## Threat model (STRIDE summary)
| Threat | Mitigation |
|---|---|
| Spoofing | Argon2id, MFA, lockout |
| Tampering | CSRF tokens, signed sessions |
| Repudiation | Audit logging |
| Information disclosure | Generic errors, CSP, no-store cache |
| Denial of service | Rate limiting |
| Elevation of privilege | Server-side session checks, timeout |

## Disclaimer
Educational project. For production use HTTPS, a production WSGI server and a managed database.
