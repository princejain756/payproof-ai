# Security Policy

## Trust Boundary & Architecture

PayProof separates untrusted language-model extraction from payment authorization decisions inside PostgreSQL 16:

1. **Pre-LLM Redaction & Directive Quarantine (`payproof/verification/scrubber.py`)**: Masks sensitive GSTIN, IFSC, IBAN, and bank-account spans and quarantines prompt-injection directives (`[QUARANTINED_DIRECTIVE_n]`) before invoice text reaches any model provider or OTLP trace payload.
2. **Deterministic Single-Transaction Settlement Kernel (`payproof/verification/kernel.py`)**: Evaluates supplier identity (`S`), purchase order (`P`), goods received (`R`), exact integer minor-unit arithmetic (`M`), registered beneficiary account (`B`), grounded source citations (`E`), and atomic entitlement locks (`U`) inside one `FOR UPDATE` row-locked, `clock_timestamp()` lease-fenced transaction.
3. **Database Privilege Separation**: Schema migrations run once via bootstrap owner `payproof`. In the split-role production mirror (`https://payproof.prince.sh`), `api-web` connects as zero-table `payproof_api` (`EXECUTE` only on 4 `SECURITY DEFINER` RPCs) and `verify-worker` connects as non-superuser `payproof_worker` (runtime DML only). Infriqa Managed Hosting (`https://payproof-ai-dev.infriqa.ai`) runs `WORKER_MODE=inline` over TLS against application role `payproof_infriqa_app`.
4. **Tenant Isolation & Public Ingress Bounds**: Pre-provisioned `org-*` tenants require constant-time `Authorization: Bearer` tokens (`HTTP 403` on unauthenticated `org-*` or `diag-*` access). Public demos are scoped to caller-chosen `X-Sandbox-Run-Id` sandboxes (`is_demo = TRUE`, 24-hour TTL, 25-job cap, `64 KiB` body limit, bounded IP/SSE rate limits). `/api/runs/{job_id}/receipt` returns pseudonymized allowlisted fields only (`shareable_redacted_pseudonymized_v1`).

## Out of Scope / Known Limits

- PayProof is a payment authorization prototype without external bank-rail disbursement or cryptographic supplier document signatures.
- Public `X-Sandbox-Run-Id` headers isolate demo workspaces and are not cryptographic authentication credentials.
- Never submit real bank account numbers, tax credentials, or production invoices into the public demo deployment.

## Reporting a Vulnerability

Please report security issues privately through GitHub Security Advisories at https://github.com/princejain756/payproof-ai/security/advisories/new or by email to `princejain756@gmail.com`. Include reproduction steps, affected commit SHA, and expected vs actual behavior. Do not open public issues with live credentials or exploit payloads targeting hosted infrastructure.
