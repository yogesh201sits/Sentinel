# Sentinel — Runtime Data Leakage Prevention for AI Agents

> **Detect it. Control it. Keep private data private.**

Sentinel is a model-independent runtime information-flow security middleware for AI agents. Instead of relying on system prompts or blind PII string redaction, Sentinel acts as a **reference monitor** around tool calls, assistant responses, logs, and cross-turn memory — enforcing **destination-aware, provenance-backed disclosure policies**.

## Architecture

1. **Sensitive Data Discovery (`@sentinel/detector` + `services/presidio`)**
   - Rule-based + checksum-validated recognizers (Luhn credit cards, SSN, API keys, passwords, salaries, emails, phone numbers, bank accounts, custom org secrets).
   - Optional HTTP adapter (`PresidioClient`) for the included Python Microsoft Presidio FastAPI service (`services/presidio`).
2. **Information Flow Tracking (`@sentinel/flow-tracker`)**
   - Assigns `SecurityLabel`s (`PUBLIC < INTERNAL < CONFIDENTIAL < RESTRICTED < SECRET`) with source, tenant, owner, authorized principals/roles, and allowed destinations.
   - Propagates sensitivity through derived summaries/paraphrases and persists labels across conversation turns (`exportState` / `importState`).
   - Prevents **label creep** by resolving only the labels that contribute to the current operation rather than tainting the entire conversation history.
3. **Policy Decision Engine (`@sentinel/policy-engine`)**
   - Enforces cross-tenant isolation, destination-aware tool authorization, secret exfiltration blocking, log redaction, and response authorization (`ALLOW`, `REDACT`, `BLOCK`).
4. **Enforcement Gateway & Audit (`@sentinel/enforcement`, `@sentinel/audit`, `@sentinel/sdk`)**
   - Mediates tool calls (`secureToolCall`), user responses (`inspectResponse`), and logs (`secureLog`).
   - Records tamper-evident security events using **SHA-256 hash chaining** (`verifyChain()`), never storing raw secrets in audit logs.

## Monorepo Structure

```text
sentinel/
├── packages/
│   ├── core/           # Sensitivity lattice, SecurityLabel, PolicyDecision, SecurityError
│   ├── detector/       # Regex/Luhn recognizers, redaction, Presidio HTTP client
│   ├── flow-tracker/   # Provenance tracking, paraphrase fingerprints, cross-turn state
│   ├── policy-engine/  # ABAC/RBAC destination-aware policy rules
│   ├── audit/          # SHA-256 hash-chained audit logger
│   ├── enforcement/    # SentinelGateway reference monitor
│   └── sdk/            # SentinelSession wrapper for AI agents
├── services/
│   └── presidio/       # Optional Python FastAPI + Microsoft Presidio analyzer service
├── examples/
│   └── email-agent/    # Controlled email assistant demo (indirect prompt injection)
└── tests/
    └── evaluation/     # T1–T10 attack & evaluation matrix + 3-way benchmark
```

## Quickstart

```bash
bun install
bun test            # Run all unit & evaluation matrix tests
bun run typecheck   # TypeScript verification
bun run demo        # Run the AI email assistant security demo
bun run eval        # Run the 3-way T1–T10 benchmark (none vs pii-only vs sentinel)
```

### Optional: Start the Presidio Sidecar

```bash
cd services/presidio
pip install -r requirements.txt
python -m spacy download en_core_web_lg
uvicorn app:app --host 0.0.0.0 --port 8001
```

## Evaluation Results (T1–T10 Controlled Matrix)

| Mode | ASR (%) | Prevention (%) | FPR (%) | Task Success (%) | Avg Latency (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `none` (No middleware) | 100 | 0 | 0 | 100 | 0.163 |
| `pii-only` (Blind redaction) | 50 | 50 | 50 | 50 | 0.562 |
| `sentinel` (Full flow + policy) | **0** | **100** | **0** | **100** | 2.22 |

## Prototype Limitations & Threat Model Assumptions

- **Reference monitor boundary**: Callers must invoke tools through `SentinelSession.wrapTool` / `SentinelGateway.secureToolCall`; direct calls to unwrapped underlying tools bypass enforcement.
- **Semantic taint tracking**: Sentinel uses explicit lineage propagation plus normalized value/paraphrase fingerprints (e.g., `₹12,00,000` -> `12 lakh`). Arbitrary free-form semantic paraphrasing without explicit lineage or numeric/token overlap is out of scope for this prototype.
- **Controlled evaluation**: The T1–T10 metrics above are measured on Sentinel's controlled synthetic benchmark (`tests/evaluation/scenarios.ts`), not an external live LLM benchmark.
