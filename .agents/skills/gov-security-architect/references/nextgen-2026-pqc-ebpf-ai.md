# Next-Gen Government Security Controls (2026 Baseline)

## 1. Post-Quantum Cryptography (PQC)
Defend long-lived citizen archives against "Harvest Now, Decrypt Later":
- Track **NIST FIPS 203 (ML-KEM)**, **FIPS 204 (ML-DSA)**, and **FIPS 205 (SLH-DSA)**.
- **Hybrid TLS 1.3:** On Nginx/HAProxy compiled against OpenSSL 3.5+ (or BoringSSL/AWS-LC), configure `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` for seamless fallback.
- **SSH:** Upgrade bastion hosts to OpenSSH 10.0+ (`mlkem768x25519-sha256` default KEX).
- Maintain a Cryptographic Bill of Materials (CBOM) and keep keys abstracted via KMS/Vault.

## 2. Kernel-Level Runtime Defense (eBPF)
- **Detection (`Falco` CO-RE eBPF):** Alert SIEM on unexpected shell spawns inside web workers, `/etc/shadow` reads, outbound reverse shells, and cloud metadata requests.
- **Prevention (`Tetragon` + `Cilium`):** Enforce in-kernel `TracingPolicy` termination for forbidden syscalls and L7 identity-aware network rules.
- **Immutable Workloads:** Distroless images (no shell/curl), `readOnlyRootFilesystem: true`, `CAP_DROP=ALL`.

## 3. Phishing-Resistant Auth & Non-Human Identities (NHI)
- Mandate FIDO2/WebAuthn hardware keys or Passkeys for portal admins, DevOps, and SOC operators; retire SMS/email OTP against AiTM phishing.
- Replace long-lived static API keys with short-lived workload credentials (SPIFFE/SPIRE, OIDC federation, or rotated mTLS certificates) tied to an explicit owner and expiry.

## 4. Supply Chain & Vulnerability Triage (KEV + EPSS)
- Generate CycloneDX/SPDX SBOMs on release; sign artifacts with Sigstore/Cosign; lock dependency hashes.
- Triage order: (1) CISA KEV active exploits -> patch or virtual-patch via WAF within 24–48h; (2) Internet-facing EPSS >= 0.50 -> patch within 7 days; (3) Verify runtime reachability before chasing low-impact scanner noise.

## 5. AI Portal & Agent Security (OWASP Agentic 2026)
- **Agentic Apps (`ASI01`–`ASI10`):** Isolate RAG documents and citizen uploads from system instructions (`ASI01`/`ASI06`), sandbox tool execution with egress allowlists (`ASI02`/`ASI05`), assign scoped revocable identities to agents (`ASI03`), and vet MCP servers/skills (`ASI04`).
- **Agentic Skills (`AST01`–`AST10`):** Never auto-modify core `SKILL.md` instructions from external web feeds (`AST05`/`AST07`); pin versions by git tag/commit hash.
- **Shadow AI & DLP:** Block pasting citizen PII, `.env` secrets, or government source code into unmanaged public AI endpoints.

## 6. Governance & Ransomware Resilience
- Align controls with **NIST CSF 2.0** (`Govern` + 5 core functions) and **NIS2** 24h/72h incident reporting SLAs.
- Maintain **3-2-1-1-0 Immutable Backups** (air-gapped or WORM object lock) with quarterly restore drills.
