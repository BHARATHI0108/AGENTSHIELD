# AGENTSHIELD
**Graph-Based Autonomous Security Middleware for Detecting, Tracing, and Containing Threat Propagation in Multi-Agent AI Systems**

AGENTSHIELD is an independent, reusable cybersecurity middleware layer positioned between AI agents. It enforces gateway-mediated communication, detects indirect/paraphrased prompt injections and behavioural drift using a dual-path engine (DTGC), traces potential blast radii with step-by-step Breadth-First Search (BFS), applies risk-aware selective node/edge containment without shutting down healthy agents, and requires multi-check security revalidation before agent recovery.

> **Safety & Ethics Notice:** All attack simulations and benchmark scenarios are **controlled synthetic payloads** executed locally inside the middleware sandbox. AGENTSHIELD never connects to external accounts, confidential datasets, or real-world target systems.

---

## Key Capabilities & Research Contribution (DTGC)

**Dual-Path Trust-Aware Graph Containment (DTGC)** integrates four testable mechanisms into a single enforceable gateway:

1. **Dual-Path Detection**
   - **Path A (Inline Fast Path, synchronous):** JSON/Pydantic schema validation, data/instruction separation markers, HMAC-SHA256 provenance verification, RBAC/tool-call enforcement, and weighted regex prompt-injection scanning. Sensitive actions are **held** until inspection finishes.
   - **Path B (Background Deep Path, asynchronous):** Embedding similarity vs. malicious intent prototypes & trusted task anchors, concept co-occurrence detection for paraphrased attacks, RAG security-policy retrieval, and online behavioural drift profiling (role deviation, rolling risk escalation, Welford message-length z-score).
   - **Configurable Risk Formula:** `R = 0.15K + 0.30S + 0.20P + 0.20B + 0.15A`, normalised `[0, 1]`. Critical permission violations block independently of aggregate `R`.
2. **Signed Message-Level Provenance Tracking**
   - Every intercepted envelope is signed with HMAC-SHA256 and linked via `correlation_id` and `parent_message_id` so inherited taint propagates across hops.
3. **Risk-Aware Graph Containment (NetworkX + BFS)**
   - BFS computes the **potential blast radius** (reachability), **not** automatic guilt. Evidence-based classification separates:
     - `CONFIRMED_SOURCE` / `COMPROMISED_PROPAGATOR` → **Quarantine Node & Edges**
     - `EXPOSED_AT_RISK` → **Restrict & Revalidate**
     - `REACHABLE_CLEAN` / `UNAFFECTED` → **Preserve Legitimate Workflow**
4. **Workflow-Preserving Recovery**
   - Tainted messages are scrubbed from active task context, validated checkpoints are restored, sensitive tools are revoked during isolation, and **agents must pass a clean revalidation probe** (restarting alone never restores trust).

---

## Project Structure

```
AGENTSHIELD/
├── backend/
│   ├── config.py                    # Configurable weights, thresholds, optional backends
│   ├── schemas.py                   # Strict Pydantic API models
│   ├── main.py                      # FastAPI REST APIs, auth, WebSocket hub
│   ├── database/
│   │   ├── db.py                    # Persistent SQLite store (11 tables)
│   │   └── schema_postgres.sql      # Production PostgreSQL DDL (10 core tables)
│   ├── middleware/
│   │   ├── gateway.py               # Central non-bypassable DTGC gateway
│   │   ├── message_interceptor.py   # Envelope capture & correlation IDs
│   │   ├── schema_validator.py      # Structure & data/instruction separation
│   │   ├── provenance.py            # HMAC-SHA256 signing & inherited taint scoring
│   │   └── access_control.py        # Per-agent RBAC & sensitive-tool enforcement
│   ├── detection/
│   │   ├── keyword_detector.py      # Fast-path pattern scanner
│   │   ├── rag_engine.py            # Policy vector store (local TF-IDF + optional ChromaDB)
│   │   ├── semantic_detector.py     # Semantic & paraphrase detector (+ optional SentenceTransformers)
│   │   ├── behaviour_detector.py    # Online behavioural baseline & drift detection
│   │   └── risk_scorer.py           # Configurable risk combiner & decision policy
│   ├── graph_engine/
│   │   ├── communication_graph.py   # Dynamic NetworkX DiGraph
│   │   ├── bfs_tracer.py            # Step-by-step BFS queue/visited snapshots
│   │   ├── propagation_analyser.py  # Evidence vs. reachability classification
│   │   └── quarantine_manager.py    # Surgical node & edge isolation
│   ├── recovery/
│   │   ├── context_manager.py       # Clean checkpoints & taint scrubbing
│   │   ├── permission_revoker.py    # Least-privilege tool revocation/restoration
│   │   └── agent_revalidator.py     # Multi-check revalidation before re-entry
│   ├── agents/
│   │   ├── base_agent.py            # Enforces gateway-only messaging (blocks direct bypass)
│   │   ├── research_agent.py
│   │   ├── analysis_agent.py
│   │   ├── coding_agent.py
│   │   ├── validation_agent.py
│   │   ├── coordinator.py
│   │   └── orchestrator.py          # 5-agent workflow & 6 attack scenarios
│   └── evaluation/
│       ├── dataset.py               # Controlled synthetic labeled benchmark (40 samples)
│       ├── metrics.py               # Precision, Recall, F1, ASR, FPR, MTTD, Latency, Preservation
│       └── benchmark_runner.py      # Compares Baseline, Model A, Model B, Full DTGC
├── dashboard/react-frontend/        # React + TypeScript + Vite + Tailwind + React Flow + Recharts
├── docs/ARCHITECTURE_AND_API.md     # Detailed API & PostgreSQL guide
├── tests/test_agentshield.py        # 9 pytest tests covering all acceptance criteria
├── start_backend.ps1
├── start_frontend.ps1
├── requirements.txt
├── requirements-optional.txt
└── .env.example
```

---

## Quick Start

### 1. Start the Backend (FastAPI + SQLite)
```powershell
.\start_backend.ps1
```
- API Docs (Swagger): `http://127.0.0.1:8000/docs`
- Health Check: `http://127.0.0.1:8000/health`
- Default local admin API key: `agentshield-admin-demo` (override via `AGENTSHIELD_ADMIN_KEY` in `.env`)

### 2. Start the Frontend Dashboard (React + Vite)
In a second terminal:
```powershell
.\start_frontend.ps1
```
- Open `http://localhost:5173`

### 3. Run Automated Tests
```powershell
& "C:\Users\Bharathi LOQ\AppData\Local\Programs\Python\Python310\python.exe" -m pytest -v
```

### 4. Staff Demo Sequence (5–7 minutes)
1. Open the dashboard **Overview** tab and click **Start Normal Workflow** (all 5 agents show green `NORMAL`).
2. Select **4. Multi-Agent Propagation (BFS)** or **2. Paraphrased Injection (Semantic)** and click **Inject Attack**.
3. Open **Threat Centre** to show `K / S / P / B / A` scores, RAG policies, and explainable detection reasons.
4. Click **Execute BFS** to step through the live BFS queue, visited sequence, and blast-radius classification table.
5. Click **Unlock Admin** (demo key: `agentshield-admin-demo`), then **Quarantine Threat** — notice `research_agent` is isolated while unrelated healthy agents continue working!
6. Click **Test Healthy Agent Continuity →** to prove legitimate traffic still delivers.
7. Open **Quarantine & Recovery**, paste an attack into the probe box to show revalidation **rejects** unsafe re-entry, then click **Revalidate & Recover** with a clean probe.
8. Open **Research Evaluation** and click **Run Evaluation** to generate live comparison charts across Baseline, Model A, Model B, and Full DTGC.

---

## Optional Backends (Sentence Transformers / ChromaDB / PostgreSQL / Ollama)
Install `requirements-optional.txt` and configure `.env`:
- `AS_USE_SENTENCE_TRANSFORMERS=true` → upgrades local semantic engine to `all-MiniLM-L6-v2`
- `AS_USE_CHROMADB=true` → persists RAG policy vectors in ChromaDB
- `DATABASE_URL=postgresql://...` → use the provided `backend/database/schema_postgres.sql` DDL
