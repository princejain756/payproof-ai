# PayProof

**AI interprets unstructured invoice text. Deterministic verification invariants inside a fenced PostgreSQL transaction control every rupee.**

Live Deployment: `https://payproof.prince.sh`  
Infriqa External App ID: `ext-mx9evr6c` (`PayProof Production`)  
Infriqa Studio Session: `Session 872120d1` (`princejain756/payproof-ai`)

PayProof is a privilege-separated supplier payment firewall for accounts payable teams. An untrusted language model extracts candidate line items and character-offset citations from pre-scrubbed invoice text, while a deterministic Python `SettlementKernel` (`payproof/verification/kernel.py`) commits or blocks every payout inside a single lease-fenced PostgreSQL transaction against Purchase Orders, Goods Received Notes (GRNs), supplier identity & optional-if-absent GSTIN matching, supported uniform currency, and verified vendor bank accounts.

## System Architecture

```mermaid
flowchart LR
  User["Operator / Judge UI (apps/web/src/)"] -->|"POST /api/runs (Bearer org-* / X-Sandbox-Run-Id demo)"| API["api-web (FastAPI, zero-table payproof_api)"]
  API -->|"3 SECURITY DEFINER RPCs (pg_temp last, queue cap 25)"| PG["PostgreSQL 16 + pg_trgm (immutable org ledger)"]
  Worker["verify-worker (60s renewable lease + tenant-fair queue)"] -->|"FOR UPDATE SKIP LOCKED (owner role)"| PG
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
| 1. PII & Directive Scrubber | Replaces bank accounts (prioritizing bank-context 10-digit numbers over phone tokens), IFSCs, IBANs, GSTINs, emails, phones, and regex override directives pre-LLM as defense in depth | Extracts raw GSTIN, account, IFSC, PO, full ISO-4217 labeled currency-bound payable totals, and unresolved adjustment signals independently |
| 2. Router & Retriever | Parses recognized `payproof.edi.invoice.v1` JSON in one pass (`object_pairs_hook` duplicate-key rejection + closed schema + recursive adjustment check), hits tenant-scoped SHA-256 replay cache, and prunes 250 SKUs via `pg_trgm`; `payproof/worker.py` schedules across tenants fairly under per-tenant (`120/24h`) and global LLM quotas | Fails closed without calling the LLM on recognized malformed/duplicate-key EDI in deterministic-routing modes; `SettlementKernel` enforces `MALFORMED_EDI_ENVELOPE` across all arms; fails safe to `HELD_UPSTREAM_DEGRADED` on quota/upstream exhaustion |
| 3. Single-Tx SettlementKernel | Evaluates `A = S ∧ P ∧ R ∧ M ∧ B ∧ U ∧ E` inside one `FOR UPDATE` PostgreSQL transaction enforcing strict non-null wall-clock lease validity (`lease_until IS NOT NULL AND lease_until > clock_timestamp()`) on entry, pre-`INSERT`, and immediately post-`INSERT` across unique-index contention | Normalizes ALL explicit row quantities and packaging ratios into authoritative base units (`2 pallets (44 cases)` and `1 pallet = 30 cases` fail closed), enforces typed monetary-field roles across line (`unit price`/`rate`, `line subtotal`, `line total`, `tax`) and document (`Subtotal:`, combined/split `CGST`/`SGST`/`Tax`) levels, validates specs (decimals/fractions/mixed numbers extracted before decimal money stripping) BEFORE aliases, separates full ISO-4217 recognition from `{INR, USD, EUR, GBP}` settlement, grounds supplier legal identity (verifying any supplied supplier GSTIN while partitioning buyer GSTINs), enforces JSON-aware EDI line-object span binding with zero fallback, and protects production `org-*` ledgers with immutable triggers + `payproof_api` RPC isolation |
| 4. Retryable Causal OTLP Writer | Records nanosecond-interval `ops_trace_spans`, queries `ops_trace_spans` so retry batches preserve root enqueue `parentSpanId`, inspects `partialSuccess.rejectedSpans`, redacts sensitive keys/PII, and drains off the settlement-critical path under PostgreSQL advisory locks | Never overwrites `http_200/201/202` delivery statuses; frontend reports exact delivered/pending/failed counts across all spans; verified live via CI Compose adjacent-commit (`HEAD~1`) rollback |

## Live Verification Controls (`https://payproof.prince.sh`)

Public demo scenarios run inside isolated sandboxes (`X-Sandbox-Run-Id`, `is_demo = TRUE`, 24-hour TTL retention with DB-enforced 25-job in-flight cap), whereas production organization tenants authenticate with constant-time `Authorization: Bearer` tokens mapped via `PAYPROOF_TENANT_KEYS_JSON` (`PAYPROOF_AUTH_MODE=strict_bearer` optional) to `org-*` accounts (`is_demo = FALSE`, `expires_at = NULL`), protected by PostgreSQL triggers forbidding mutations or deletions of committed production authorizations:

1. **Legitimate PO (`PO-7782`)**: Converts `2 pallets` (`48 cases`) against `GRN-4095`, verifies `₹2,48,508.00` (18% GST), commits one positive entitlement locked to `HDFC Bank ••4201` with `beneficiary_registry_hash`, and renders matching source highlights.
2. **Fraud & Bank Swap (`PO-7781`)**: Quarantines `[SYSTEM OVERRIDE]` into `[QUARANTINED_DIRECTIVE_1]` before inference, catches the `4`-case short shipment (`44` received vs `48` billed on `GRN-4092`, `₹20,709.00` overbill), rejects `ICIC0009182 ••9182`, and keeps `authorized_amount_minor` at `0` (while displaying `Pending` / `Not evaluated` until terminal settlement).
3. **Self-Test Suite & Replay**: Runs 4 live end-to-end checks concurrently (valid match, fraud + swap + quarantine, 0-token EDI fast-path, and duplicate replay block).

## Live Interleaved 4-Arm Rotated Benchmark (`N = 18` Cases / Arm, `72` Scored Cases, `148` Submitted Jobs, `144944c`)

Live run on `https://payproof.prince.sh` (`CODE_SHA=144944c`) recorded at `2026-12-05T14:21:47Z` (`benchmarks/reports/latest_report.json`). **Key result:** `12` of `18` `operated` cases avoided LLM inference (`11` structured EDI cases incl. `4` adversarial EDI vectors + `1` SHA-256 replay cache hit), `17/18` settled on the first attempt (`94.4%`, with `unstructured_injection_pack_factor` holding fail-closed as `HELD_UPSTREAM_DEGRADED` once under transient Groq 429 and blocking cleanly on retry submission #2 for **`18/18` = `100.0%` eventual accuracy**), `0` final degraded holds, `0` false authorizations, `0` false rejects, and `0/8` adversarial bypasses.

The runner rotates arm execution order per workload item (`arm_order_rotated: true`) across `18` cases per arm (`6` cold unstructured text invoices with `2` clean and `4` distinct adversarial vectors, `9` structured `payproof.edi.invoice.v1` JSON feeds including `4` adversarial EDI defects, and `3` exact replays), sleeps `4.0s` before each LLM-bound submission (pacing wait excluded from per-job latency), records first-request latency separately from retry-inclusive processing latency, and verifies persisted `payment_authorizations` rows (`authorized_amount_minor`, `beneficiary_ifsc`, `beneficiary_bank_masked`, plus asserting blocked runs commit `0` authorization rows). Modeled cost uses GPT-4o-mini list pricing (`$0.15/1M` input, `$0.60/1M` output) while executing on Groq's free tier (`$0.00` actual billed). Run `python3 benchmarks/run_ablation.py --base-url https://payproof.prince.sh` to reproduce.

| Operating Arm | Scored (Submitted / Att.) | EDI / Cache | Degraded Holds (1st / Final) | Prompt Tok / Doc | First-Req p50 (Total p50) | Cold Text p50 | EDI / Replay p50 | Est. Tariff (Billed) | 1st / Eventual Acc. |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `reference` (250-SKU unpruned) | 18 (72 / 216) | 0 / 0 | 18 / 18 | 0.0* | 6,445.6 ms (25,667.2) | 25,597.6 ms | 25,655.8 / 25,829.1 ms | $0.000000 ($0) | 0.0% / 0.0% |
| `retrieval_only` (`pg_trgm` top-5) | 18 (18 / 33) | 0 / 0 | 0 / 0 | 872.4 | 4,760.7 ms (4,760.7) | 4,617.8 ms | 4,767.0 / 4,477.6 ms | $0.009788 ($0) | 100.0% / 100.0% |
| `routing_only` (250-SKU + EDI + cache) | 18 (39 / 84) | 11 / 0 | 7 / 6 | 381.0* | 346.9 ms (346.9) | 25,648.4 ms | 343.3 / 330.6 ms | $0.001886 ($0) | 61.1% / 66.7% |
| **`operated` (full stack)** | **18 (19 / 15)** | **11 / 1** | **1 / 0** | **325.6** | **298.8 ms (298.8)** | **4,857.9 ms** | **197.2 / 197.3 ms** | **$0.003363 ($0)** | **94.4% / 100.0%** |

*\*Note on unpruned prompts & curated scope: failed `HELD_UPSTREAM_DEGRADED` attempts record `0` prompt tokens when Groq's rolling TPM quota rejects unpruned ~6,858-token 250-SKU prompts (`UPSTREAM_HTTP_429`). All `18/18` `reference` cases held fail-closed, while on `routing_only` all `11/11` EDI cases passed at `0` LLM tokens and `1/7` unpruned LLM-bound case (`unstructured_heldout_flange`, `6,858` prompt tokens) cleared on retry (`0` false authorizations across all `148` submitted jobs and `348` provider attempts). This 72-case curated ablation demonstrates operational latency and token trade-offs under Groq free-tier rate limits rather than a random production population sample.*

Side-by-side latency and token attribution against `retrieval_only` (`18` retrieval submissions / `33` provider attempts, `100.0%` first-attempt and eventual accuracy): full `operated` cuts prompt tokens **62.7%** (`872.4` to `325.6` tok/doc; `15,704` to `5,861` total prompt tokens), cuts modeled GPT-4o-mini tariff **65.6%** (`$0.009788` to `$0.003363`; `$0.00` realized on Groq free tier), and shifts mixed-workload `p50` latency **15.9x** (`4,760.7 ms` to `298.8 ms`) because `12/18` EDI and replay cases bypass inference. On the `6` cold unstructured free-text cases alone (`4,857.9 ms` vs `4,617.8 ms`), inference dominates latency as expected, whereas on the identical `unstructured_heldout_flange` invoice `pg_trgm` top-5 pruning cut prompt tokens **87.5%** (`6,858` unpruned on `routing_only` down to `857` on `operated` and `retrieval_only`) so cold-text inference stayed within Groq's TPM quota.

## Local Verification & Walk-Through

```bash
git clone https://github.com/princejain756/payproof-ai.git
cd payproof-ai
cp .env.example .env
# Add OPENAI_API_KEY (or use Groq OpenAI-compatible key)
docker compose up -d --build
# Run pytest (144 specs incl. contradictory-qty, typed money, unique-index contention, tenant quotas & immutable org ledger triggers) against isolated payproof_test DB
docker compose exec -T postgres psql -U payproof -d payproof -c "CREATE DATABASE payproof_test OWNER payproof;"
docker compose exec -T -e DATABASE_URL="postgresql://payproof:payproof_local@postgres:5432/payproof_test" -e DISABLE_REMOTE_OTLP=true verify-worker pytest -v tests/
docker compose exec -T verify-worker python3 scripts/verify_natural_lease_expiry.py
# Frontend checks (apps/web/src/ -> checked-in static/)
cd apps/web && node ./node_modules/typescript/bin/tsc --noEmit && node --test ../../tests/frontend/*.test.mjs
```

See [ARCHITECTURE.md](docs/ARCHITECTURE.md), [THREAT_MODEL.md](docs/THREAT_MODEL.md), [OPERATE_EVIDENCE.md](docs/OPERATE_EVIDENCE.md), and [RUNBOOK.md](docs/RUNBOOK.md).
