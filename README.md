# MCPAudit-Agent

An autonomous multi-step AI agent that audits Model Context Protocol (`.mcp.json`) configurations for **leaked credentials, risky server permissions, and context-window token bloat** — instrumented end-to-end with **Sentry AI Agent Tracing** (`@sentry/node` v11).

- **Live Interactive Demo (no login required):** https://mcpaudit-agent.tunansong06.workers.dev
- **Model Backend:** Cloudflare Workers AI (`@cf/meta/llama-3.1-8b-instruct-fast`) + optional OpenAI-compatible fallback
- **Telemetry:** `@sentry/node` v11 (`gen_ai.invoke_agent`, `gen_ai.chat`, `gen_ai.execute_tool`, `Sentry.setConversationId`, `Sentry.setUser`)

---

## Why I Built It (and What Sentry Traces Uncovered)

Developers routinely attach 6–12 MCP servers to Claude Code, Cursor, or Windsurf without realizing that tool schemas alone burn 15,000–25,000 context tokens per turn and `.mcp.json` files often contain hardcoded database URIs or root filesystem mounts.

`MCPAudit-Agent` runs a 3-turn audit workflow (`analyze_mcp_config` -> live `fetch_github_repo_metadata` -> live `inspect_a2a_agent_card` -> `generate_hardened_patch`). Before instrumenting it with Sentry AI Agent Tracing, the agent **always returned a confident-sounding report** — hiding three major production bugs:

| Metric (3 Conversations / 9 Real Turns Each) | `v1-buggy` (Before Sentry) | `v2-fixed` (After Sentry) | Delta |
|---|---:|---:|---:|
| **Tool Calls** | 26 | 18 (deduplicated) | **-30.8%** |
| **Silent Tool Errors** | **19 (73.1% failure rate)** | **0 (0.0%)** | **-100%** |
| **Total Input Tokens (9 turns)** | **27,121** (`3,013`/turn) | **3,083** (`343`/turn) | **-88.6%** |
| **Enterprise Turn-1 Latency** | **7,985 ms** (serial loop) | **4,540 ms** (`Promise.all`) | **-43.1%** |
| **Overall Avg Turn Latency** | **3,358 ms** | **2,444 ms** | **-27.2%** |

### Three Real Bugs Found Directly in Sentry UI

1. **73.1% Silent Tool Failure Rate (`AI Agents Tool Details` & `Conversations`):**
   `fetch_github_repo_metadata` received full GitHub URLs (`https://github.com/...`) and npm package specs (`@playwright/mcp@latest`), and `inspect_a2a_agent_card` received bare hostnames (`openagentforum.com`). Because errors were caught and passed back as JSON strings, the LLM quietly hallucinated around missing data. Sentry `gen_ai.execute_tool` spans immediately surfaced 16 `ToolInputValidationError` and 3 `InvalidAgentCardUrlError` failures.
   **Fix:** Deterministic `normalizeRepoSlug()` + `normalizeHttpsOrigin()` + deduplicated repo cache before tool execution -> **0% error rate**.

2. **88.6% Wasted Input Tokens (`AI Agents Model Details`):**
   `v1-buggy` dumped raw GitHub API JSON payloads into the prompt and carried unpruned raw dumps across all 3 turns (`3,013` avg input tokens/turn; `30,204` total input tokens across the 18 runs, 89.8% from `v1-buggy` alone).
   **Fix:** Compact structured tool-output projection (`stars`, `archived`, `license`, `pushed_at`, `open_issues`) + bounded 2-turn summary memory -> **343 avg input tokens/turn (-88.6%)**.

3. **Serial Tool-Call Waterfall (`Traces` Waterfall):**
   `v1-buggy` called every external GitHub/A2A tool sequentially in a `for...of` loop and redundantly re-fetched the top repo on Turn 2 (`7,985 ms` Turn 1 on enterprise configs).
   **Fix:** Deduplicate repo lookups + parallel `Promise.all` fan-out -> **4,540 ms (-43.1% on Turn 1)**.

---

## Screenshots from Sentry

### AI Agents Overview & Conversations
![Sentry AI Agents Overview](screenshots/01-ai-agents-overview.png)
![Sentry AI Agents Conversations](screenshots/04b-conversations.png)

### Tool Errors & Token Usage Breakdown
![Sentry AI Agents Tool Details](screenshots/02-ai-agents-tools.png)
![Sentry AI Agents Model Details](screenshots/03-ai-agents-models.png)

### Before vs After Trace Waterfalls
![Before v1-buggy Waterfall](screenshots/05a-trace-v1-buggy.png)
![After v2-fixed Waterfall](screenshots/05b-trace-v2-fixed.png)

### Live Public Web Demo
![Live Cloudflare Worker Demo](screenshots/06-live-demo-ui.png)

---

## Quick Start

```bash
npm install
npm test

cp .env.example .env
# Fill SENTRY_DSN and OPENAI_API_KEY (or WORKER_API_TOKEN)

# Run Before (v1-buggy) benchmark and send traces to Sentry
SENTRY_RELEASE="mcpaudit-agent@1.0.0-buggy" npm run audit:buggy

# Run After (v2-fixed) benchmark and send traces to Sentry
SENTRY_RELEASE="mcpaudit-agent@2.0.0-fixed" npm run audit:fixed
```

## Repository Layout

- [`src/instrument.mjs`](src/instrument.mjs) — `@sentry/node` v11 initialization (`tracesSampleRate: 1.0`, `sendDefaultPii: true`)
- [`src/agent.mjs`](src/agent.mjs) — Multi-turn `MCPAuditAgent` with `gen_ai.invoke_agent`, `gen_ai.chat`, `gen_ai.execute_tool`, `Sentry.setConversationId`, and `Sentry.setUser`
- [`src/tools.mjs`](src/tools.mjs) — Live GitHub, A2A agent card, static MCP secret/token analyzer, and hardened patch generator
- [`src/run-benchmark.mjs`](src/run-benchmark.mjs) — Reproducible 3-conversation (9-turn) benchmark harness
- [`worker/index.js`](worker/index.js) — Live Cloudflare Worker interactive UI + Workers AI Llama 3.1 8B backend
- [`test/tools.test.mjs`](test/tools.test.mjs) — Unit tests (`npm test`)

## License

MIT
