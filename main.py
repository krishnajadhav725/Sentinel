"""Sentinel — HTTP security header and TLS certificate auditor."""

from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import urlparse
import socket
import ssl

import certifi
import requests
from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

app = FastAPI(title="Sentinel")

INDEX_PATH = Path(__file__).resolve().parent / "templates" / "index.html"

# Points sum to 100. The grade is this total after the TLS adjustment below.
HEADER_CHECKS = [
    {
        "name": "Strict-Transport-Security",
        "severity": "High",
        "weight": 25,
        "explanation": "Without HSTS, a browser can be talked into using an unencrypted connection on a later visit.",
        "nginx": 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
        "vercel": """{
  "headers": [
    {
      "source": "/(.*)",
      "headers": [
        { "key": "Strict-Transport-Security", "value": "max-age=31536000; includeSubDomains" }
      ]
    }
  ]
}""",
    },
    {
        "name": "Content-Security-Policy",
        "severity": "High",
        "weight": 30,
        "explanation": "CSP tells the browser which sources may load scripts and frames, which stops most cross-site scripting.",
        "nginx": (
            'add_header Content-Security-Policy "default-src \'self\'; '
            "script-src 'self'; object-src 'none'; base-uri 'self'; "
            'frame-ancestors \'none\'" always;'
        ),
        "vercel": """{
  "headers": [
    {
      "source": "/(.*)",
      "headers": [
        {
          "key": "Content-Security-Policy",
          "value": "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
        }
      ]
    }
  ]
}""",
    },
    {
        "name": "X-Frame-Options",
        "severity": "Medium",
        "weight": 20,
        "explanation": "This header stops other sites from framing your pages, which is the setup used for clickjacking.",
        "nginx": 'add_header X-Frame-Options "SAMEORIGIN" always;',
        "vercel": """{
  "headers": [
    {
      "source": "/(.*)",
      "headers": [
        { "key": "X-Frame-Options", "value": "SAMEORIGIN" }
      ]
    }
  ]
}""",
    },
    {
        "name": "X-Content-Type-Options",
        "severity": "Medium",
        "weight": 15,
        "explanation": "nosniff stops the browser from guessing a file type, so an upload cannot be executed as a script.",
        "nginx": 'add_header X-Content-Type-Options "nosniff" always;',
        "vercel": """{
  "headers": [
    {
      "source": "/(.*)",
      "headers": [
        { "key": "X-Content-Type-Options", "value": "nosniff" }
      ]
    }
  ]
}""",
    },
    {
        "name": "Referrer-Policy",
        "severity": "Low",
        "weight": 10,
        "explanation": "This header limits how much of the current URL is leaked to other sites when someone follows a link.",
        "nginx": 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
        "vercel": """{
  "headers": [
    {
      "source": "/(.*)",
      "headers": [
        { "key": "Referrer-Policy", "value": "strict-origin-when-cross-origin" }
      ]
    }
  ]
}""",
    },
]


class ScanRequest(BaseModel):
    url: str


def normalize_url(raw: str) -> tuple[str, str]:
    """Add https:// when the scheme is missing, and drop any userinfo."""
    text = raw.strip()
    if "://" not in text:
        text = "https://" + text

    parsed = urlparse(text)
    host = parsed.hostname
    if parsed.scheme not in ("http", "https") or not host:
        raise ValueError("Enter a valid http or https URL.")

    netloc = f"[{host}]" if ":" in host else host
    if parsed.port:
        netloc = f"{netloc}:{parsed.port}"

    path = parsed.path or ""
    query = f"?{parsed.query}" if parsed.query else ""
    return f"{parsed.scheme}://{netloc}{path}{query}", host


def check_tls(hostname: str) -> dict:
    """Open a TLS socket to hostname:443 and read the peer certificate expiry.

    A verified handshake is required. HTTP-only hosts, timeouts, and invalid
    certificates are reported as a failed check instead of raising.
    """
    # requests verifies with the certifi bundle. The stdlib default on Windows
    # uses the OS store and can reject a public cert it cannot chain ("unable
    # to get local issuer"). Use the same bundle so the TLS check matches the fetch.
    context = ssl.create_default_context(cafile=certifi.where())
    try:
        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as tls_sock:
                cert = tls_sock.getpeercert()

        # notAfter looks like "Jun 15 12:00:00 2026 GMT". parsedate_to_datetime
        # handles that form on Windows, where strptime %Z often rejects "GMT".
        expires = parsedate_to_datetime(cert["notAfter"])
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        days = (expires - datetime.now(timezone.utc)).days

        if days < 0:
            status = "expired"
        elif days <= 30:
            status = "expiring"
        else:
            status = "valid"

        return {
            "ok": days >= 0,
            "status": status,
            "days_remaining": days,
            "expires_at": expires.date().isoformat(),
            "error": None,
        }
    except ssl.SSLCertVerificationError as exc:
        detail = str(exc).lower()
        if "expired" in detail:
            message = "The certificate on port 443 is expired or not currently valid."
            status = "expired"
        else:
            message = "The certificate on port 443 is not trusted."
            status = "invalid"
        return _tls_failure(status, message)
    except socket.timeout:
        return _tls_failure("unavailable", "Timed out connecting to port 443.")
    except socket.gaierror:
        return _tls_failure("unavailable", "Could not resolve the hostname.")
    except ConnectionRefusedError:
        return _tls_failure("unavailable", "Port 443 refused the connection. This host may be HTTP-only.")
    except OSError:
        return _tls_failure("unavailable", "Could not open a TLS connection on port 443.")
    except (KeyError, TypeError, ValueError):
        return _tls_failure("invalid", "The server sent a certificate with no readable expiry date.")


def _tls_failure(status: str, message: str) -> dict:
    return {
        "ok": False,
        "status": status,
        "days_remaining": None,
        "expires_at": None,
        "error": message,
    }


def audit_headers(response_headers) -> list[dict]:
    findings = []
    for spec in HEADER_CHECKS:
        value = response_headers.get(spec["name"])
        present = bool(value and str(value).strip())
        findings.append(
            {
                "name": spec["name"],
                "status": "present" if present else "missing",
                "value": str(value) if present else None,
                "severity": spec["severity"],
                "weight": spec["weight"],
                "points": spec["weight"] if present else 0,
                "explanation": spec["explanation"],
                "nginx": spec["nginx"],
                "vercel": spec["vercel"],
            }
        )
    return findings


def grade_for(score: int) -> str:
    """Map the 0–100 score onto a letter. 90 A, 80 B, 70 C, 60 D, below that F."""
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def apply_tls_to_score(header_score: int, tls: dict) -> int:
    """Start from the header points (0–100), then fold in the certificate.

    A missing, untrusted, or expired certificate caps the score at 49 so
    response headers alone cannot pass the audit. A cert inside 30 days
    costs 10 points; one inside 7 days costs 20.
    """
    if not tls["ok"]:
        return min(header_score, 49)

    days = tls["days_remaining"]
    if days is not None and days <= 7:
        return max(header_score - 20, 0)
    if days is not None and days <= 30:
        return max(header_score - 10, 0)
    return header_score


def failure(message: str, kind: str, status_code: int = 400) -> JSONResponse:
    return JSONResponse(
        {"ok": False, "error": message, "error_kind": kind},
        status_code=status_code,
    )


def fetch_failure(url: str, hostname: str, message: str, kind: str) -> JSONResponse:
    """HTTP fetch failed. Still report the port-443 certificate when we can."""
    return JSONResponse(
        {
            "ok": False,
            "error": message,
            "error_kind": kind,
            "url": url,
            "ssl": check_tls(hostname),
        }
    )


@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    return HTMLResponse(INDEX_PATH.read_text(encoding="utf-8"))


@app.post("/api/scan")
def scan(body: ScanRequest):
    try:
        url, hostname = normalize_url(body.url)
    except ValueError as exc:
        return failure(str(exc), "invalid_url")

    try:
        # Follow redirects and send a standard User-Agent so sites don't drop the request.
        headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Sentinel/1.0"}
        response = requests.get(url, headers=headers, timeout=10, allow_redirects=True)
    except requests.exceptions.SSLError as exc:
        return fetch_failure(
            url,
            hostname,
            f"TLS verification failed: {exc}",
            "tls",
        )
    except requests.exceptions.Timeout:
        return fetch_failure(
            url,
            hostname,
            "The host did not respond within 10 seconds.",
            "unreachable",
        )
    except requests.exceptions.RequestException as exc:
        return fetch_failure(url, hostname, f"Could not reach URL: {exc}", "unreachable")

    # Grade the host that actually sent the headers after redirects.
    final_host = urlparse(response.url).hostname or hostname
    tls = check_tls(final_host)
    findings = audit_headers(response.headers)
    header_score = sum(item["points"] for item in findings)
    score = apply_tls_to_score(header_score, tls)

    return {
        "ok": True,
        "url": url,
        "final_url": response.url,
        "status_code": response.status_code,
        "grade": grade_for(score),
        "score": score,
        "header_score": header_score,
        "ssl": tls,
        "headers": findings,
    }


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("main:app", host="127.0.0.1", port=8000)