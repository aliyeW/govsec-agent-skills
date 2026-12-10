# OWASP ASVS 5.0 — Government Portal & E-Service Profile

Apply **Level 2** across V1–V17 and **Level 3** on **V6, V7, V8, V9, V10, V11, V12, V16**.

| Chapter | Domain | Target | Mandatory Verification Points (`ASVS v5.0.0-X.Y.Z`) |
| :--- | :--- | :---: | :--- |
| **V1** | Encoding & Sanitization | L2 | Context-aware output encoding; allowlist HTML sanitization (DOMPurify/Bleach); parameterized queries and safe OS/LDAP/template APIs. |
| **V2** | Validation & Business Logic | L2 | Server-side schema validation (type, bounds, allowlist regex); state-machine enforcement on multi-step citizen appeals; atomic DB locks against race conditions/TOCTOU. |
| **V3** | Web Frontend Security | L2 | Nonce-based `Content-Security-Policy` (no `unsafe-inline`/`unsafe-eval`); `X-Content-Type-Options: nosniff`; `frame-ancestors 'none'`; CSRF tokens + `SameSite`; SRI on external assets; no auth tokens in `localStorage`/`sessionStorage`. |
| **V4** | API & Web Service | L2 | Strict `Content-Type: application/json`; reject unknown fields; enforce payload size and JSON depth caps; exact CORS origin allowlist; versioned paths (`/api/v1/`). |
| **V5** | File Handling | L2 | Magic-byte + MIME + extension allowlist validation; random UUID filenames; non-executable storage outside webroot; AV/CDR scanning; `realpath` traversal checks. |
| **V6** | Authentication | **L3** | Argon2id (`m=19456, t=2, p=1` min) or bcrypt (`cost>=12`); NIST SP 800-63B password length + breach checks; phishing-resistant MFA (FIDO2/Passkeys or TOTP) for admins; progressive brute-force throttling; non-enumerating login errors. |
| **V7** | Session Management | **L3** | >=128-bit CSPRNG session IDs; `__Host-` cookie with `HttpOnly; Secure; SameSite=Strict/Lax`; regenerate ID on login/elevation; idle (10–30m) and absolute (8–12h) timeouts; server-side revocation on logout or password change. |
| **V8** | Authorization | **L3** | Default-deny RBAC/ABAC on every route; object ownership bound to server session (`WHERE id = ? AND owner_id = ?`) to block IDOR/BOLA; function-level checks on admin/internal endpoints (BFLA). |
| **V9** | Self-Contained Tokens | **L3** | Asymmetric JWT signing (`EdDSA`/`ES256`/`RS256`); pin `alg` explicitly; validate `iss`, `aud`, `exp`, `nbf`, `jti`; short-lived Access Tokens (5–15m); rotating opaque Refresh Tokens with reuse detection; no sensitive PII in unencrypted payloads. |
| **V10** | OAuth & OIDC | **L3** | Authorization Code Flow with PKCE (`S256`); verify `state` and `nonce`; exact `redirect_uri` allowlist; verify ID tokens against cached IdP JWKS; revoke tokens on logout. |
| **V11** | Cryptography | **L3** | AES-256-GCM or ChaCha20-Poly1305 with unique nonces; ban MD5, SHA-1, DES, 3DES, RC4, ECB; OS CSPRNG only; separate key storage (KMS/Vault/HSM) with rotation. |
| **V12** | Secure Communication | **L3** | TLS 1.2/1.3 AEAD ciphers only; HSTS preload; strict upstream certificate validation (ban `verify=False`); mTLS between portal and backend e-service APIs. |
| **V13** | Configuration | L2 | Zero hardcoded secrets; debug mode and stack traces off in prod; disable unused HTTP methods (`TRACE`); block SSRF to `169.254.169.254`; isolate dev/staging/prod keys. |
| **V14** | Data Protection | L2 | Classify citizen PII; minimize retention; `Cache-Control: no-store, private` on authenticated/PII responses; mask PII in exports and logs; encrypted backups with tested restores. |
| **V15** | Secure Coding & Architecture | L2 | Maintain SBOM; block Mass Assignment via explicit DTOs (V15.3.3); SSRF egress allowlist + DNS rebinding protection (V15.3.2); ban unsafe deserialization (`unserialize`, `pickle.loads`). |
| **V16** | Security Logging & Errors | **L3** | Structured UTC JSON logs with `trace_id`, actor hash, source IP, action, outcome; real-time ship to append-only SIEM; strip CRLF against log injection; mask secrets/PII; fail closed on exceptions. |
| **V17** | WebRTC & Real-Time | L2 | Authenticate WebSocket handshakes; validate `Origin`; cap per-connection message size and rate; enforce WSS/DTLS-SRTP. |
