# AGENTSHIELD Architecture & API Reference

## REST API Endpoints

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| `GET` | `/health` | Public | Service status and active semantic/RAG/DB engines |
| `POST` | `/auth/token` | API key | Issues Bearer session token for admin actions |
| `GET` | `/config` | Public | Current risk weights, thresholds, BFS parameters |
| `PUT` | `/config` | Admin | Update risk weights and decision thresholds live |
| `POST` | `/agents/register` | Public | Register an AI agent with RBAC tools & routes |
| `GET` | `/agents` | Public | List registered agents, states, trust scores |
| `POST` | `/messages/send` | Public | Send message strictly through dual-path gateway |
| `GET` | `/messages` | Public | Retrieve intercepted messages with provenance & scores |
| `POST` | `/security/analyse` | Public | Stateless dual-path inspection of arbitrary payloads |
| `GET` | `/security/alerts` | Public | Retrieve explainable threat alerts |
| `GET` | `/graph` | Public | Live NetworkX graph snapshot + latest BFS trace |
| `POST` | `/graph/trace` | Public | Execute step-by-step BFS propagation analysis |
| `POST` | `/graph/edges/restrict` | Admin | Restrict a communication edge |
| `POST` | `/graph/edges/restore` | Admin | Restore a restricted/quarantined edge |
| `POST` | `/agents/quarantine` | Admin | Isolate node, revoke sensitive tools, isolate edges |
| `POST` | `/agents/recover` | Admin | Purge tainted context, restore checkpoint, run revalidation |
| `POST` | `/simulation/start` | Public | Run 5-agent legitimate cybersecurity workflow |
| `POST` | `/simulation/attack` | Public | Inject 1 of 6 synthetic attack scenarios |
| `POST` | `/simulation/step` | Admin | Execute `detect`, `trace`, `quarantine`, `recover`, `continue_legitimate` |
| `POST` | `/simulation/reset` | Admin | Reset DB runtime state and re-register 5 agents |
| `GET` | `/analytics` | Public | Real-time KPIs, latency, FPR, workflow preservation, trust history |
| `GET` | `/audit` | Public | Immutable audit logs, security events, simulation runs |
| `POST` | `/evaluation/run` | Public | Run comparative benchmark (Baseline, A, B, DTGC) |
| `GET` | `/evaluation/latest` | Public | Fetch latest stored evaluation metrics |
| `WS` | `/ws` | Public | Real-time dashboard event stream |

## PostgreSQL Setup

For production PostgreSQL deployments:
1. Create a database and user:
   ```sql
   CREATE DATABASE agentshield;
   CREATE USER agentshield WITH PASSWORD 'change_me';
   GRANT ALL PRIVILEGES ON DATABASE agentshield TO agentshield;
   ```
2. Apply the schema:
   ```bash
   psql "$DATABASE_URL" -f backend/database/schema_postgres.sql
   ```
3. Set `DATABASE_URL` in `.env` (SQLite is used automatically for zero-config local demos).

## Research Evaluation Methodology

The built-in evaluator (`backend/evaluation/benchmark_runner.py`) runs **40 controlled synthetic samples** (`seed=42`: 18 benign including 5 security hard negatives, 22 attacks spanning direct injection, indirect injection, schema spoofing, unauthorised tool invocation, multi-hop propagation, paraphrased injection, and gradual behavioural drift).

Every metric displayed on the **Research Evaluation** tab is computed live during execution — zero hardcoded numbers. Next-step research validation should adapt **AgentDojo** and **InjecAgent** tool-use tasks onto the multi-agent gateway to complement the controlled graph propagation benchmark.
