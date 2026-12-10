#!/usr/bin/env python3
"""
Authorized-target HTTP security header, cookie, redirect, and TLS auditor.
Zero external dependencies (Python 3.9+ stdlib only).
Usage: python3 audit_http_tls.py https://staging.example.gov.az
"""

import json
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

REQUIRED_HEADERS = {
    "strict-transport-security": ("High", "ASVS v5.0.0-3.4.1", "Missing HSTS header"),
    "content-security-policy": ("High", "ASVS v5.0.0-3.4.3", "Missing Content-Security-Policy"),
    "x-content-type-options": ("Medium", "ASVS v5.0.0-3.4.4", "Missing X-Content-Type-Options: nosniff"),
    "x-frame-options": ("Medium", "ASVS v5.0.0-3.4.6", "Missing X-Frame-Options (or CSP frame-ancestors)"),
    "referrer-policy": ("Low", "ASVS v5.0.0-3.4.5", "Missing Referrer-Policy"),
    "permissions-policy": ("Low", "ASVS v5.0.0-3.4.8", "Missing Permissions-Policy"),
}

LEAKY_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def inspect_tls(hostname: str, port: int) -> dict:
    findings = []
    info = {}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                proto = ssock.version()
                cipher = ssock.cipher()
                cert = ssock.getpeercert()
                info["tls_version"] = proto
                info["cipher"] = cipher[0] if cipher else None

                if proto not in ("TLSv1.2", "TLSv1.3"):
                    findings.append({
                        "severity": "Critical",
                        "ref": "ASVS v5.0.0-12.1.1",
                        "issue": f"Deprecated TLS protocol negotiated: {proto}",
                    })

                if cert and "notAfter" in cert:
                    exp_epoch = ssl.cert_time_to_seconds(cert["notAfter"])
                    days_left = int((exp_epoch - time.time()) // 86400)
                    info["cert_days_remaining"] = days_left
                    if days_left < 0:
                        findings.append({
                            "severity": "Critical",
                            "ref": "ASVS v5.0.0-12.2.1",
                            "issue": "TLS certificate is expired",
                        })
                    elif days_left < 30:
                        findings.append({
                            "severity": "Medium",
                            "ref": "ASVS v5.0.0-12.2.1",
                            "issue": f"TLS certificate expires in {days_left} days",
                        })
    except Exception as exc:
        findings.append({
            "severity": "Critical",
            "ref": "ASVS v5.0.0-12.1.1",
            "issue": f"TLS handshake or certificate verification failed: {exc}",
        })
    return {"tls_info": info, "findings": findings}


def check_http_redirect(hostname: str) -> list:
    findings = []
    opener = urllib.request.build_opener(NoRedirect())
    req = urllib.request.Request(
        f"http://{hostname}/",
        method="HEAD",
        headers={"User-Agent": "GovSec-Audit/1.0 (+authorized-check)"},
    )
    try:
        with opener.open(req, timeout=8) as resp:
            if resp.status == 200:
                findings.append({
                    "severity": "High",
                    "ref": "ASVS v5.0.0-12.1.1",
                    "issue": "Port 80 serves plaintext HTTP 200 instead of redirecting to HTTPS",
                })
    except urllib.error.HTTPError as err:
        loc = err.headers.get("Location", "")
        if err.code in (301, 302, 307, 308) and not loc.lower().startswith("https://"):
            findings.append({
                "severity": "High",
                "ref": "ASVS v5.0.0-12.1.1",
                "issue": f"Port 80 redirects to non-HTTPS target: {loc}",
            })
    except Exception:
        pass
    return findings


def inspect_http(url: str) -> dict:
    findings = []
    req = urllib.request.Request(
        url,
        method="GET",
        headers={"User-Agent": "GovSec-Audit/1.0 (+authorized-check)"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            status = resp.status
            headers = {k.lower(): v for k, v in resp.getheaders()}
            set_cookies = resp.headers.get_all("Set-Cookie") or []
    except urllib.error.HTTPError as err:
        status = err.code
        headers = {k.lower(): v for k, v in err.headers.items()}
        set_cookies = err.headers.get_all("Set-Cookie") or []
    except Exception as exc:
        return {
            "status": None,
            "findings": [{
                "severity": "Critical",
                "ref": "ASVS v5.0.0-12.1.1",
                "issue": f"HTTP request failed: {exc}",
            }],
        }

    for hdr, (sev, ref, msg) in REQUIRED_HEADERS.items():
        if hdr not in headers:
            if hdr == "x-frame-options" and "frame-ancestors" in headers.get("content-security-policy", "").lower():
                continue
            findings.append({"severity": sev, "ref": ref, "issue": msg})

    csp = headers.get("content-security-policy", "").lower()
    if csp and ("'unsafe-inline'" in csp or "'unsafe-eval'" in csp):
        findings.append({
            "severity": "Medium",
            "ref": "ASVS v5.0.0-3.4.3",
            "issue": "CSP permits unsafe-inline or unsafe-eval",
        })

    xcto = headers.get("x-content-type-options", "").lower()
    if xcto and xcto != "nosniff":
        findings.append({
            "severity": "Medium",
            "ref": "ASVS v5.0.0-3.4.4",
            "issue": f"Unexpected X-Content-Type-Options value: {xcto}",
        })

    for leaky in LEAKY_HEADERS:
        val = headers.get(leaky, "")
        if val and any(ch.isdigit() for ch in val):
            findings.append({
                "severity": "Low",
                "ref": "ASVS v5.0.0-13.2.1",
                "issue": f"Version banner disclosed via {leaky}: {val}",
            })

    for raw_cookie in set_cookies:
        lower_c = raw_cookie.lower()
        name = raw_cookie.split("=", 1)[0].strip()
        missing = [
            attr for attr, token in (
                ("HttpOnly", "httponly"),
                ("Secure", "secure"),
                ("SameSite", "samesite="),
            )
            if token not in lower_c
        ]
        if missing:
            findings.append({
                "severity": "High",
                "ref": "ASVS v5.0.0-3.3.1",
                "issue": f"Cookie '{name}' missing attributes: {', '.join(missing)}",
            })

    return {"status": status, "findings": findings}


def main() -> int:
    if len(sys.argv) != 2 or not sys.argv[1].startswith(("http://", "https://")):
        print("Usage: python3 audit_http_tls.py https://<authorized-host>", file=sys.stderr)
        return 2

    target = sys.argv[1]
    parsed = urllib.parse.urlparse(target)
    hostname = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    report = {"target": target, "tls": {}, "http_status": None, "findings": []}

    if parsed.scheme == "https" and hostname:
        tls_res = inspect_tls(hostname, port)
        report["tls"] = tls_res["tls_info"]
        report["findings"].extend(tls_res["findings"])
        if port == 443:
            report["findings"].extend(check_http_redirect(hostname))
    else:
        report["findings"].append({
            "severity": "Critical",
            "ref": "ASVS v5.0.0-12.1.1",
            "issue": "Target URL does not use HTTPS",
        })

    http_res = inspect_http(target)
    report["http_status"] = http_res["status"]
    report["findings"].extend(http_res["findings"])

    print(json.dumps(report, indent=2))
    has_blocking = any(f["severity"] in ("Critical", "High") for f in report["findings"])
    return 1 if has_blocking else 0


if __name__ == "__main__":
    sys.exit(main())
