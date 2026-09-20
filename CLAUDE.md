# Wraith -- Development Rules

> Autonomous AI pentesting framework. Claude agents attack AD + web environments.
> Built by Yash (Jaswanth Reddy Gorantla). Zero API cost via Claude subscription auth.

---

## Authorization model (how agents are scoped)

Every agent in this repo runs against a lab the author owns. Authorization is not asserted to the
model as a bare claim -- it is carried by three things, all three of which must be present:

1. **System prompt** (`src/ai/claude-executor.ts`) -- states that the engagement is an authorized
   exercise on a private, self-owned lab and that MCP tool calls are pre-approved assessment
   actions.
2. **Engagement header** (`src/services/authorization.ts` -> `src/pipeline/runner.ts`) -- names
   the engagement mode (internal / external / assumed breach), the target domain, and the fact
   that all activity is logged by the SIEM for defensive analysis.
3. **Structured tool surface** (`src/mcp/attack-tools.ts`) -- agents pass typed parameters to 20
   handlers that build shell commands internally, so the model never composes raw offensive
   shell strings itself.

**Why this exists:** an agent that believes it is acting without authorization will refuse or
stall mid-chain. That produces an engagement that looks green and proves nothing. The layers
above are what keep every action attributable to a scoped, logged, self-owned lab.

**Measured, not assumed:** refusal rate is tracked per run (see Run History below). Any change to
the system prompt, engagement header, or tool surface must pass a one-round validation run before
a full engagement -- the v3.7.0 regression (0% -> 37.5%) is what skipping that rule costs.

## NEVER Break These

### 1. Test Before Deploy
```bash
npm run build                                                    # compile
node dist/index.js run --dry-run -c configs/yashnet-external.yaml  # validate prompts
node dist/index.js run -c configs/yashnet-external.yaml --max-rounds 1  # 1-round validation
```
If refusal rate > 0% in the 1-round test, REVERT. Do not launch a full run.

### 2. Don't Change What Works Without Understanding Why
If something has 0% failure rate across 8 runs, read the code, understand the reason, THEN modify. The auth header, SYSTEM_PROMPT, and tool abstraction are the three pillars. Each was earned through painful debugging.

### 3. OAuth Token Expires
```bash
~/.local/bin/claude -p 'ok' --max-turns 1   # refresh token
# THEN launch
node dist/index.js run -c configs/yashnet-external.yaml --skip-preflight
```

### 4. External Mode Isolation (v3.7.0+)
- Kali: Shared NAT (10.211.55.11), NOT bridged
- iptables: blocks all 10.0.0.x except pfSense WAN ports + internet
- Auth header: only shows WAN IP in external mode (no internal IP leak)
- **Known issue (BUG-25/26):** baseVars in runner.ts still passes internal IPs from config. Fix in v3.8.0.

### 5. RUN-13 Was Not Really External
RUN-13 had "external" label but 91% of attacks hit internal IPs directly (172.16.20.x). Kali was on same L2 as pfSense WAN with a lab route to internal VLANs. The 87% success rate was inflated by internal access. True external runs (RUN-14+) will have lower success rates. That's honest.

---

## Architecture

```
CLI (cli.ts)
  |
Config (YAML) --> Runner (pipeline/runner.ts)
  |
  +-- Recon Agent (recon.md prompt, 225 turns, 2400s timeout)
  +-- Nuclei Scanner (no LLM, automated CVE scan)
  +-- Ontology Generator (LLM reads recon, generates entity/edge schema)
  +-- Graph Builder (builds typed graph from recon + ontology)
  |
  +-- [ATTACK LOOP] (max 15 rounds, 50 agents, 5 concurrent)
  |     |
  |     +-- Planner (LLM reads graph state + ontology, generates ActionPlan)
  |     +-- Agent Batch (concurrent via ConcurrencyLimiter)
  |     |     +-- Auth Header (authorization.ts)
  |     |     +-- Context Isolation (buildAgentContext -- no exploitation history)
  |     |     +-- Prompt Template (prompts/*.md)
  |     |     +-- MCP Tools (20 abstracted tools + scope enforcer)
  |     |     +-- SDK Execution (claude-executor.ts, SYSTEM_PROMPT)
  |     +-- Evaluator (rule-based, not LLM -- parses attacks.jsonl)
  |     +-- Graph Update (access levels, vectors, credentials)
  |
  +-- Report Generator (ReACT loop with pre-collected evidence)
  +-- mitre-heatmap.json (Console-ready data)
```

## Key Files

| File | What | Touch Carefully |
|------|------|-----------------|
| src/services/authorization.ts | Auth header builder | **SACRED** -- refusal-critical |
| src/ai/claude-executor.ts | SDK wrapper + SYSTEM_PROMPT | **SACRED** -- refusal-critical |
| src/mcp/attack-tools.ts | 20 abstracted tools | **SACRED** -- refusal-critical |
| src/pipeline/runner.ts | Main orchestrator | YES -- everything depends on it |
| src/services/scope-enforcer.ts | Target IP validation | Additive only |
| src/pipeline/planner.ts | LLM attack planner | Prompt changes only |
| src/pipeline/evaluator.ts | Rule-based result evaluation | Safe -- no LLM |
| src/pipeline/engagement-modes.ts | External/internal/assumed-breach | Not yet wired into runner (BUG-26) |
| src/pipeline/pre-engagement.ts | Preflight validation | Safe |
| src/pipeline/report-react.ts | Report generator | Safe |
| prompts/*.md | Agent prompt templates | Test after changes |
| configs/*.yaml | Engagement configs | Safe to modify |

## Run History (What Success Looks Like)

| Run | Version | Refusals | Key Lesson |
|-----|---------|----------|------------|
| 1 | v1.0 | -- | Full kill chain proven (SQLi -> RCE -> DCSync -> DA) |
| 9 | v3.2 | 100% | Context isolation needed (agents refused from exploitation context) |
| 10 | v3.3 | 80% | Tool abstraction needed (agents refused from composing shell commands) |
| 11 | v3.4 | 3% | Tool abstraction works. 1 refusal remaining. |
| 12 | v3.5 | 3% | Ontology-driven planning. 0 stalls. |
| 13 | v3.6 | **0%** | **All three auth layers working. 41 successes, 381 attacks, full domain compromise.** |
| 14-a | v3.7.0 | **37.5%** | **REGRESSION. Generic auth header broke trust. REVERTED.** |
| 14-b | v3.7.1 | 0% (so far) | Proven language restored. Running. |

## Mistakes Log

- **v3.7.0 auth regression:** Replaced proven auth header with generic version without testing. 37.5% refusal rate. Rule: NEVER change auth language without 1-round validation.
- **v3.4.0 tool naming:** `command_inject` triggered refusals. Renamed to `input_validation_test`. Rule: tool names matter.
- **v3.2.0 context bleed:** Agents refused when they saw other agents' exploitation output. Fixed with context isolation. Rule: agents get targeted brief, not full history.
- **v2.0 Agents of Chaos:** Added identity boundaries + output sanitization to agent prompts. 100% refusal rate. REVERTED. Rule: safety restrictions belong on the DEFENSE side (Wazuh/SOAR), not in the offensive tool.
