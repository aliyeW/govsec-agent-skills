# E-Service RESTful API, Authentication & CMS Hardening

## 1. RESTful API & JSON Integration (Portal <-> Online Application)
- Accept `application/json; charset=utf-8` strictly; disable XML external entities (XXE) if any legacy SOAP bridge exists.
- Validate payloads against OpenAPI 3.1 / JSON Schema (Pydantic, Zod, Symfony Validator, Jakarta Validation) with `additionalProperties: false`.
- Require `Idempotency-Key` on citizen submission endpoints (`POST /api/v1/applications`) to prevent duplicate submissions and replay issues.
- **Zero SQL Injection:** Ban concatenated SQL strings. Use ORM builders or prepared statements (`PDO::ATTR_EMULATE_PREPARES => false`, parameterized `psycopg`/`mysql2`). Separate runtime DB credentials from migration credentials.
- **RFC 9457 Error Responses:** Return generic client errors with `trace_id` for SIEM correlation; never leak SQL errors, paths, or stack traces.

## 2. Authentication, Authorization & Sessions
- **SSO / National e-ID (OIDC / SAML):** Validate cryptographic signatures, `iss`, `aud`, and `exp` on the backend. Never trust an unsigned `X-User-Id` header unless enforced over an internal mTLS gateway.
- **Sessions & Tokens:** Browser portals use Redis-backed sessions + `__Host-session` (`HttpOnly; Secure; SameSite=Lax; Path=/`). Service APIs use short-lived JWTs (5–15 min) with Redis revocation lists for immediate logout.
- **Anti-IDOR:** Scope every citizen record query by the verified server-side actor ID. Expose non-sequential UUIDv4/ULID case references instead of sequential database integers.

## 3. CMS Hardening
- Move/restrict admin panels to management VPN/IP allowlist + mandatory MFA.
- Disable built-in theme/plugin file editors and mount code directories read-only where possible.
- Verify uploads by magic bytes + MIME + size cap; re-encode uploaded images to strip EXIF and polyglot payloads; block `.php`/script execution inside `/uploads/` and `/media/` at Nginx level.
- Remove unused plugins, demo themes, `.git`, `.env`, `phpinfo.php`, and `.sql`/`.zip` backups from webroot.
