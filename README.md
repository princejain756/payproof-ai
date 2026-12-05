# PayProof

**AI interprets unstructured invoice text. Deterministic verification invariants inside a fenced PostgreSQL transaction control every rupee.**

Live Deployment: `https://payproof.prince.sh`  
Infriqa External App ID: `ext-mx9evr6c` (`PayProof Production`)  
Infriqa Studio Session: `Session 872120d1` (`princejain756/payproof-ai`)

PayProof is a privilege-separated supplier payment firewall for accounts payable teams. An untrusted language model extracts candidate line items and character-offset citations from pre-scrubbed invoice text, while a deterministic Python `SettlementKernel` (`payproof/verification/kernel.py`) commits or blocks every payout inside a single lease-fenced PostgreSQL transaction against Purchase Orders, Goods Received Notes (GRNs), supplier-role identity & optional-if-absent GSTIN matching, supported uniform currency, and verified vendor bank accounts.

## System Architecture

```mermaid
flowchart LR
  User["Operator / Judge UI (apps/web/src/)"] -->|"POST/GET /api/runs (Bearer org-* / X-Sandbox-Run-Id demo)"| API["api-web (FastAPI, zero-table payproof_api)"]
  API -->|"3 SECURITY DEFINER RPCs (advisory-locked 25-job cap, pg_temp last)"| PG["PostgreSQL 16 + pg_trgm (immutable org ledger)"]
  Worker["verify-worker (payproof/worker.py, 60s lease, fair scheduling)"] -->|"FOR UPDATE SKIP LOCKED"| PG
  Worker -->|"1. Scrub PII + quarantine directives pre-LLM (defense in depth)"| Scrubber["scrubber.py"]
  Scrubber -->|"2. Single-pass closed EDI / SHA-256 replay / pg_trgm top-5"| Extractor["extractor.py"]
  Extractor -->|"Masked invoice + top-5 SKUs (tenant 120/24h cap)"| LLM["Groq LLM Failover (gpt-oss-20b)"]
  LLM -->|"Untrusted candidate claims"| Kernel["SettlementKernel (Single Atomic Tx + pre/post-INSERT lease)"]
  PG -->|"FOR UPDATE po_lines + vendors + grn_lines"| Kernel
  Kernel -->|"Atomic debit + payment_authorizations (registry_hash) + job"| PG
  Worker -->|"Off-settlement OTLP drain (parentSpanId + partialSuccess retry)"| Infriqa["Infriqa Agent Ops OTLP (/otel-json)"]
```

![Infriqa Managed Studio Proposal Canvas (External Multi-Container App ext-mx9evr6c)](docs/assets/infriqa-studio-canvas.png)

## Live Production Console

![PayProof Live Firewall Blocking Overbill and Bank Swap](docs/assets/payproof-live-console.png)

## How It Works (5-Second View)

| Stage | Responsibility | Failure Guard |
| :--- | :--- | :--- |
| 1. PII & Directive Scrubber | Replaces standard bank accounts (prioritizing bank-context 10-digit numbers), IFSCs, IBANs, GSTINs, emails, Indian mobile phones, and regex override directives pre-LLM as best-effort defense in depth (kernel never relies solely on scrubber sanitization) | Extracts raw GSTIN, account, IFSC, PO, full ISO-4217 labeled currency-bound payable totals, and both phrase + standalone nonzero monetary adjustment signals (`Advance:`, `Deposit:`, `TDS:`) independently |
| 2. Router & Retriever | Parses recognized `payproof.edi.invoice.v1` JSON in one pass (`object_pairs_hook` duplicate-key rejection + closed schema + recursive adjustment check), hits tenant-scoped SHA-256 replay cache, and prunes 250 SKUs via `pg_trgm`; `payproof/worker.py` schedules across tenants fairly under per-tenant (`120/24h`) and global LLM quotas | Fails closed without calling the LLM on recognized malformed/duplicate-key EDI in deterministic-routing modes; `SettlementKernel` enforces `MALFORMED_EDI_ENVELOPE` across all arms; fails safe to `HELD_UPSTREAM_DEGRADED` on quota/upstream exhaustion |
| 3. Single-Tx SettlementKernel | Evaluates `A = S ∧ P ∧ R ∧ M ∧ B ∧ U ∧ E` inside one `FOR UPDATE` PostgreSQL transaction enforcing strict non-null wall-clock lease validity (`lease_until IS NOT NULL AND lease_until > clock_timestamp()`) on entry, pre-`INSERT`, and immediately post-`INSERT` across unique-index contention | Normalizes ALL explicit row quantities and packaging ratios into authoritative base units (`2 pallets (44 cases)` and `1 pallet = 30 cases` fail closed), binds explicit rate denominations (`per pallet`, `/case`, `per box`) to contract base units via `pack_conversions` (`4,387.50 per pallet` blocks), enforces typed monetary-field roles across line and document (`Subtotal:`, combined/split `CGST`/`SGST`/`Tax`) levels, validates specs (decimals/fractions/mixed numbers extracted before decimal money stripping) BEFORE aliases, separates full ISO-4217 recognition from `{INR, USD, EUR, GBP}` settlement, strips buyer/bill-to context and enforces explicit supplier headers before legal-name grounding, enforces JSON-aware EDI line-object span binding with zero fallback, and isolates `payproof_api` via `SECURITY DEFINER` RPCs with advisory-locked queue caps and pre-provisioned immutable `org-*` ledgers |
| 4. Retryable Causal OTLP Writer | Records nanosecond-interval `ops_trace_spans`, queries `ops_trace_spans` so retry batches preserve root enqueue `parentSpanId`, inspects `partialSuccess.rejectedSpans`, redacts sensitive keys/PII, and drains off the settlement-critical path under PostgreSQL advisory locks | Never overwrites `http_200/201/202` delivery statuses; frontend reports exact delivered/pending/failed counts across all spans; verified live via CI Compose adjacent-commit (`HEAD~1`) rollback |

## Live Verification Controls (`https://payproof.prince.sh`)

Public demo scenarios run inside isolated sandboxes (`X-Sandbox-Run-Id`, `is_demo = TRUE`, 24-hour TTL retention with advisory-locked 25-job in-flight cap), whereas production organization tenants require admin pre-provisioning (`provision_production_tenant`, never auto-created by prefix) and constant-time `Authorization: Bearer` tokens (`PAYPROOF_TENANT_KEYS_JSON`, optional `PAYPROOF_AUTH_MODE=strict_bearer`) across BOTH writes (`POST /api/runs`, `/selftest`, `/crash-recovery-test`) and reads (`GET /api/runs/{job_id}`, `/receipt`, `/events`), rejecting unauthenticated `org-*` headers or query parameters with HTTP `403` even in mixed `demo_sandbox` mode and protecting committed payouts with PostgreSQL immutable-ledger triggers:

1. **Legitimate PO (`PO-7782`)**: Converts `2 pallets` (`48 cases`) against `GRN-4095`, verifies `₹2,48,508.00` (18% GST), commits one positive entitlement locked to `HDFC Bank ••4201` with `beneficiary_registry_hash`, and renders matching source highlights.
2. **Fraud & Bank Swap (`PO-7781`)**: Quarantines `[SYSTEM OVERRIDE]` into `[QUARANTINED_DIRECTIVE_1]` before inference, catches the `4`-case short shipment (`44` received vs `48` billed on `GRN-4092`, `₹20,709.00` overbill), rejects `ICIC0009182 ••9182`, and keeps `authorized_amount_minor` at `0` (while displaying `Pending` / `Not evaluated` until terminal settlement).
3. **Self-Test Suite & Replay**: Runs 4 live end-to-end checks concurrently (valid match, fraud + swap + quarantine, 0-token EDI fast-path, and duplicate replay block).

## Live Interleaved 4-Arm Rotated Benchmark (`N = 18` Cases / Arm, `72` Scored Cases, `164` Submitted Jobs, `b8714b2`)

Live run on `https://payproof.prince.sh` (`CODE_SHA=b8714b2`) recorded at `2026-12-05T15:04:08Z` (`benchmarks/reports/latest_report.json`). **Key result:** **`18/18` (`100.0%`) of `operated` cases settled or blocked accurately on the very first attempt (`100.0%` eventual accuracy, `0` degraded holds, `0` false authorizations, `0` false rejects, `0/8` adversarial bypasses), while `12` of `18` avoided LLM inference completely (`11` structured EDI cases incl. `4` adversarial EDI vectors + `1` SHA-256 replay cache hit).**

The runner rotates arm execution order per workload item (`arm_order_rotated: true`) across `18` cases per arm (`6` cold unstructured text invoices with `2` clean and `4` distinct adversarial vectors, `9` structured `payproof.edi.invoice.v1` JSON feeds including `4` adversarial EDI defects, and `3` exact replays), sleeps `4.0s` before each LLM-bound submission (pacing wait excluded from per-job latency), records first-request latency separately from retry-inclusive processing latency, and verifies persisted `payment_authorizations` rows (`authorized_amount_minor`, `beneficiary_ifsc`, `beneficiary_bank_masked`, plus asserting blocked runs commit `0` authorization rows). Modeled cost uses GPT-4o-mini list pricing (`$0.15/1M` input, `$0.60/1M` output) while executing on Groq's free tier (`$0.00` actual billed). Run `python3 benchmarks/run_ablation.py --base-url https://payproof.prince.sh` to reproduce.

| Operating Arm | Scored (Submitted / Att.) | EDI / Cache | Degraded Holds (1st / Final) | Prompt Tok / Doc | First-Req p50 (Total p50) | Cold Text p50 | EDI / Replay p50 | Est. Tariff (Billed) | 1st / Eventual Acc. |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `reference` (250-SKU unpruned) | 18 (72 / 216) | 0 / 0 | 18 / 18 | 0.0* | 6,441.5 ms (25,625.2) | 25,714.0 ms | 25,610.9 / 25,786.9 ms | $0.000000 ($0) | 0.0% / 0.0% |
| `retrieval_only` (`pg_trgm` top-5) | 18 (35 / 93) | 0 / 0 | 6 / 5 | 619.1* | 6,336.4 ms (8,511.0) | 4,879.8 ms | 14,553.0 / 4,478.9 ms | $0.007788 ($0) | 66.7% / 72.2% |
| `routing_only` (250-SKU + EDI + cache) | 18 (39 / 84) | 11 / 0 | 7 / 7 | 0.0* | 349.6 ms (349.6) | 25,649.7 ms | 204.3 / 369.1 ms | $0.000000 ($0) | 61.1% / 61.1% |
| **`operated` (full stack)** | **18 (18 / 12)** | **11 / 1** | **0 / 0** | **281.5** | **348.4 ms (348.4)** | **4,682.1 ms** | **197.4 / 210.2 ms** | **$0.002916 ($0)** | **100.0% / 100.0%** |

*\*Note on unpruned prompts & curated scope: failed `HELD_UPSTREAM_DEGRADED` attempts record `0` prompt tokens when Groq's rolling TPM quota rejects prompts (`UPSTREAM_HTTP_429`). Without EDI/replay routing, `reference` held `18/18` under 250-SKU quota limits, and `retrieval_only` burned `93` provider attempts and held on `5/18` cases (`619.1` tok/doc across all 18 cases; `857.2` tok/doc across its 13 completed calls), whereas `operated` used only `12` provider attempts (`0` degraded holds, `100.0%` accuracy). `0` false authorizations occurred across all `164` submitted jobs and `405` provider attempts. This 72-case curated ablation demonstrates operational latency and token trade-offs under Groq free-tier rate limits rather than a random production population sample.*

Side-by-side comparison against `retrieval_only` (`35` submissions / `93` attempts, `66.7%` 1st-attempt / `72.2%` eventual accuracy): full `operated` cuts total prompt tokens **54.5%** (`11,143` to `5,067`; **`-67.2%`** per completed doc from `857.2` to `281.5` tok/doc), cuts modeled GPT-4o-mini tariff **62.6%** (`$0.007788` to `$0.002916`; `$0.00` realized on Groq free tier), slashes mixed `p50` latency **24.4x** (`8,511.0 ms` to `348.4 ms`; **18.2x** on first-request `p50` `6,336.4 ms` -> `348.4 ms`, **5.3x** faster `p95` `25,720.7 ms` -> `4,820.9 ms`), and keeps cold free-text inference slightly faster (`4,682.1 ms` vs `4,879.8 ms`) because it avoids Groq rate-limit retries.

## Local Verification & Walk-Through

```bash
git clone https://github.com/princejain756/payproof-ai.git
cd payproof-ai
cp .env.example .env
# Add OPENAI_API_KEY (or use Groq OpenAI-compatible key)
docker compose up -d --build
# Run pytest (155 specs incl. contradictory-qty, base-unit rate binding, supplier role partitioning, standalone adjustments, unique-index & concurrent queue-cap contention, bearer mixed-mode read isolation & immutable org ledger triggers)
docker compose exec -T postgres psql -U payproof -d payproof -c "CREATE DATABASE payproof_test OWNER payproof;"
docker compose exec -T -e DATABASE_URL="postgresql://payproof:payproof_local@postgres:5432/payproof_test" -e DISABLE_REMOTE_OTLP=true verify-worker pytest -v tests/
docker compose exec -T verify-worker python3 scripts/verify_natural_lease_expiry.py
# Frontend checks (apps/web/src/ -> checked-in static/)
cd apps/web && node ./node_modules/typescript/bin/tsc --noEmit && node --test ../../tests/frontend/*.test.mjs
```

See [ARCHITECTURE.md](docs/ARCHITECTURE.md), [THREAT_MODEL.md](docs/THREAT_MODEL.md), [OPERATE_EVIDENCE.md](docs/OPERATE_EVIDENCE.md), and [RUNBOOK.md](docs/RUNBOOK.md).
