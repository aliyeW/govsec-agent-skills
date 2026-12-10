# Infrastructure, Perimeter, WAF, IDS/IPS, DDoS & SIEM Hardening

## 1. Linux Host Hardening (Ubuntu / RHEL)
- **SSH:** `PermitRootLogin no`, `PasswordAuthentication no`, Ed25519 keys only, restricted to management VPN/bastion via `nftables`/`ufw`.
- **Firewall:** Default-deny inbound; expose only `80/tcp` (301 redirect) and `443/tcp` publicly. Bind DB (`3306`/`5432`), Redis (`6379`), and internal APIs to localhost or private VLAN/WireGuard.
- **Sysctl (`/etc/sysctl.d/99-govsec.conf`):**
  - `net.ipv4.tcp_syncookies = 1`
  - `net.ipv4.conf.all.rp_filter = 1`
  - `net.ipv4.conf.all.accept_redirects = 0` & `accept_source_route = 0`
  - `kernel.kptr_restrict = 2` & `kernel.dmesg_restrict = 1`
  - `fs.protected_hardlinks = 1` & `fs.protected_symlinks = 1`
- **Process Isolation:** Run app workers as non-login users with `systemd` hardening (`NoNewPrivileges=true`, `ProtectSystem=strict`, `PrivateTmp=true`).
- **FIM & Patching:** File integrity monitoring (Wazuh/AIDE) on `/etc`, `/usr/bin`, and webroot; staged patching from staging to production.

## 2. TLS & Reverse Proxy Rules
- TLS 1.2 and 1.3 only; `server_tokens off`; hide `X-Powered-By` and upstream `Server` headers.
- **Critical Nginx Rule:** Any `location` block that sets `add_header` overrides all `server`-level `add_header` directives. Always include `assets/govsec-headers.conf` inside every `location` block that adds `Cache-Control` or `X-Robots-Tag`.
- Enforce mTLS (`ssl_verify_client on`) on internal service-to-service API hops.

## 3. WAF, IDS/IPS & DDoS Defense
- **WAF (ModSecurity v3 + OWASP CRS v4 / Hardware WAF):** Run `DetectionOnly` for 7–14 days to tune false positives on UTF-8 citizen form submissions, then enable `SecRuleEngine On` (anomaly thresholds: 5 inbound / 4 outbound).
- **IDS/IPS:** Network-level Suricata (inline IPS or span IDS) + host-level Wazuh Agent and CrowdSec/Fail2ban blocking scanners and auth bursts.
- **DDoS:** Upstream ISP scrubbing + kernel SYN cookies at L3/L4; tiered Nginx `limit_req_zone` (auth, API, general), `limit_conn_zone`, 10s client timeouts, and bounded `client_max_body_size` at L7.

## 4. Load Balancing & Safe Caching
- Active-active reverse proxy pair (HAProxy/Nginx + Keepalived or hardware LB) with internal-only `/healthz` checks.
- Cache only static assets (`CSS`, `JS`, `WebP`, fonts) and public non-personalized pages.
- Never cache responses carrying `Authorization`, session cookies, CSRF tokens, or citizen PII — always set `Cache-Control: no-store, no-cache, must-revalidate, private`.

## 5. SIEM Integration & Alert Triggers
- **Sources:** Nginx JSON access/error logs, WAF audit log, app security audit log (`assets/siem-event-schema.json`), IdP/SSO logs, OS `auth.log`/`auditd`, firewall/IDS events, DB privilege/DDL changes.
- **Transport:** Real-time TLS forwarding via Wazuh Agent, Filebeat/Vector, or rsyslog RELP/TLS.
- **Mandatory Alerts:**
  1. 5+ failed admin logins or 20+ failed citizen logins from one source within 5 minutes.
  2. WAF block on `/admin` or `/api/v1/` followed by 200/500 responses.
  3. RBAC change, new privileged account, or SSH key addition.
  4. HTTP 5xx exceeding 2% over 3 minutes or sudden 429 flood.
  5. FIM change in webroot or `/etc/nginx/` outside an approved maintenance window.
- **PII Masking:** Log salted SHA-256 actor hashes or masked IDs (`***4A9X`), never plaintext passwords, tokens, or full national IDs.
