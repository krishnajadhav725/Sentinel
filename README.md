# Sentinel

A minimal FastAPI web app that audits HTTP security headers and TLS certificate expiry on port 443.

![Sentinel scan result](assets/screenshot.png)

## What it checks
- **SSL/TLS Certificate:** Connects on port 443 using Python's `ssl`/`socket` modules with the `certifi` CA bundle and reports expiry date and days remaining.
- **5 Security Headers:** `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, and `Referrer-Policy`.
- **Scoring & Fixes:** Calculates a 0–100 score (letter grade A–F) factoring in certificate validity, and provides copy-paste remediation snippets for Nginx and `vercel.json`.

## Setup & Run

```bash
pip install -r requirements.txt
uvicorn main:app --reload