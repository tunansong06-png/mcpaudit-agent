import { Sentry } from "./instrument.mjs";
import {
  TOOL_DEFINITIONS,
  analyzeMcpConfig,
  fetchGitHubRepoMetadata,
  inspectA2AAgentCard,
  generateHardenedPatch,
  normalizeRepoSlug
} from "./tools.mjs";

const SYSTEM_PROMPT =
  "You are MCPAudit-Agent, a pragmatic AI security and context-window optimization engineer auditing Model Context Protocol (.mcp.json) configurations. Answer concisely with specific server names, concrete token estimates, and actionable remediation steps.";

const MODEL_NAME = "llama-3.1-8b-instruct-fast";
const WORKER_LLM_URL = process.env.WORKER_LLM_URL || "https://mcpaudit-agent.tunansong06.workers.dev/api/llm";

async function callModelBackend(messages, maxTokens = 420) {
  const workerToken = process.env.WORKER_API_TOKEN;
  if (workerToken) {
    const resp = await fetch(WORKER_LLM_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Authorization": `Bearer ${workerToken}`
      },
      body: JSON.stringify({ messages, max_tokens: maxTokens, temperature: 0.2 })
    });
    const data = await resp.json();
    if (!resp.ok || !data.ok) {
      throw new Error(`Worker LLM error (${resp.status}): ${data.error || "unknown"}`);
    }
    return {
      text: data.text,
      usage: data.usage,
      model: MODEL_NAME
    };
  }

  const openaiKey = process.env.OPENAI_API_KEY;
  if (openaiKey) {
    const model = process.env.OPENAI_MODEL || "gpt-4o-mini";
    const resp = await fetch("https://api.openai.com/v1/chat/completions", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Authorization": `Bearer ${openaiKey}`
      },
      body: JSON.stringify({ model, messages, max_tokens: maxTokens, temperature: 0.2 })
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(`OpenAI API error (${resp.status}): ${JSON.stringify(data)}`);
    return {
      text: data.choices?.[0]?.message?.content || "",
      usage: data.usage,
      model
    };
  }

  throw new Error("Set WORKER_API_TOKEN (Cloudflare Workers AI) or OPENAI_API_KEY to run MCPAudit-Agent.");
}

async function tracedTool(toolName, description, args, fn) {
  return Sentry.startSpan(
    {
      op: "gen_ai.execute_tool",
      name: `execute_tool ${toolName}`,
      attributes: {
        "gen_ai.operation.name": "execute_tool",
        "gen_ai.tool.name": toolName,
        "gen_ai.tool.type": "function",
        "gen_ai.tool.description": description,
        "gen_ai.tool.input": JSON.stringify(args),
        "gen_ai.tool.call.arguments": JSON.stringify(args)
      }
    },
    async (span) => {
      try {
        const result = await fn();
        const serialized = JSON.stringify(result);
        span.setAttributes({
          "gen_ai.tool.output": serialized.slice(0, 8000),
          "gen_ai.tool.call.result": serialized.slice(0, 8000),
          "gen_ai.tool.call.result.size": Buffer.byteLength(serialized)
        });
        return { ok: true, result };
      } catch (err) {
        span.setStatus({ code: 2, message: "internal_error" });
        span.setAttributes({
          "error.type": err?.name || "ToolExecutionError",
          "gen_ai.tool.output": JSON.stringify({ error: err?.message || String(err) })
        });
        Sentry.captureException(err, {
          tags: { tool_name: toolName }
        });
        return { ok: false, error: err?.message || String(err), errorType: err?.name || "ToolExecutionError" };
      }
    }
  );
}

async function tracedChat({ messages, conversationId, turnIndex, maxTokens }) {
  return Sentry.startSpan(
    {
      op: "gen_ai.chat",
      name: `chat ${MODEL_NAME}`,
      attributes: {
        "gen_ai.operation.name": "chat",
        "gen_ai.provider.name": "cloudflare-workers-ai",
        "gen_ai.system": "cloudflare-workers-ai",
        "gen_ai.request.model": MODEL_NAME,
        "gen_ai.request.temperature": 0.2,
        "gen_ai.request.max_tokens": maxTokens,
        "gen_ai.conversation.id": conversationId,
        "gen_ai.system_instructions": JSON.stringify([{ type: "text", content: SYSTEM_PROMPT }]),
        "gen_ai.input.messages": JSON.stringify(messages).slice(0, 14000),
        "gen_ai.request.messages": JSON.stringify(messages).slice(0, 14000),
        "agent.turn_index": turnIndex
      }
    },
    async (span) => {
      const res = await callModelBackend(messages, maxTokens);
      const outMsg = [{ role: "assistant", parts: [{ type: "text", content: res.text }] }];
      span.setAttributes({
        "gen_ai.response.model": res.model,
        "gen_ai.output.messages": JSON.stringify(outMsg),
        "gen_ai.response.text": JSON.stringify([res.text]),
        "gen_ai.response.finish_reasons": JSON.stringify(["stop"]),
        "gen_ai.usage.input_tokens": res.usage.prompt_tokens,
        "gen_ai.usage.output_tokens": res.usage.completion_tokens,
        "gen_ai.usage.total_tokens": res.usage.total_tokens
      });
      return res;
    }
  );
}

export class MCPAuditAgent {
  constructor({ mode = "v2-fixed", conversationId, user }) {
    this.mode = mode;
    this.agentName = mode === "v1-buggy" ? "mcpaudit-v1-buggy" : "mcpaudit-v2-fixed";
    this.conversationId = conversationId;
    this.user = user;
    this.history = [];
    this.repoCache = new Map();
    this.lastAnalysis = null;
    this.rawArtifactBlob = "";
  }

  async runTurn({ turnIndex, userPrompt, config, a2aHost }) {
    const turnStart = Date.now();
    let toolCalls = 0;
    let toolErrors = 0;

    return Sentry.withIsolationScope(async () => {
      Sentry.setConversationId(this.conversationId);
      if (this.user) Sentry.setUser(this.user);
      Sentry.setTag("agent.mode", this.mode);
      Sentry.setTag("agent.turn", String(turnIndex));

      return Sentry.startSpan(
        {
          op: "gen_ai.invoke_agent",
          name: `invoke_agent ${this.agentName}`,
          forceTransaction: true,
          attributes: {
            "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": this.agentName,
            "gen_ai.provider.name": "cloudflare-workers-ai",
            "gen_ai.system": "cloudflare-workers-ai",
            "gen_ai.request.model": MODEL_NAME,
            "gen_ai.conversation.id": this.conversationId,
            "gen_ai.system_instructions": JSON.stringify([{ type: "text", content: SYSTEM_PROMPT }]),
            "gen_ai.tool.definitions": JSON.stringify(TOOL_DEFINITIONS),
            "gen_ai.request.available_tools": JSON.stringify(TOOL_DEFINITIONS),
            "gen_ai.input.messages": JSON.stringify([{ role: "user", content: userPrompt }]),
            "agent.mode": this.mode,
            "agent.turn_index": turnIndex
          }
        },
        async (rootSpan) => {
          const toolEvidence = {};

          if (turnIndex === 1) {
            toolCalls++;
            const staticRes = await tracedTool(
              "analyze_mcp_config",
              TOOL_DEFINITIONS[0].description,
              { serverCount: Object.keys(config?.mcpServers || {}).length },
              async () => analyzeMcpConfig(config)
            );
            if (!staticRes.ok) toolErrors++;
            this.lastAnalysis = staticRes.result;
            toolEvidence.staticAnalysis = staticRes.result;

            if (this.mode === "v1-buggy") {
              // Bug #1 + #3: Serial execution, unnormalized inputs (silent 404/validation failures), duplicate repo calls, bloated raw JSON dumps
              const repoDumps = [];
              for (const srv of this.lastAnalysis.servers) {
                toolCalls++;
                const r = await tracedTool(
                  "fetch_github_repo_metadata",
                  TOOL_DEFINITIONS[1].description,
                  { repo: srv.rawRepoInput },
                  () => fetchGitHubRepoMetadata(srv.rawRepoInput, "v1-buggy", null)
                );
                if (!r.ok) toolErrors++;
                repoDumps.push({ server: srv.name, input: srv.rawRepoInput, ...r });
              }

              toolCalls++;
              const a2a = await tracedTool(
                "inspect_a2a_agent_card",
                TOOL_DEFINITIONS[2].description,
                { host: a2aHost },
                () => inspectA2AAgentCard(a2aHost, "v1-buggy")
              );
              if (!a2a.ok) toolErrors++;

              toolEvidence.repos = repoDumps;
              toolEvidence.a2a = a2a;
              this.rawArtifactBlob = JSON.stringify({ config, staticAnalysis: this.lastAnalysis, repoDumps, a2a }, null, 2);
            } else {
              // v2-fixed: Deterministic normalization + deduplication + parallel Promise.all fan-out + compact projection
              const uniqueSlugs = [...new Set(this.lastAnalysis.servers.map((s) => normalizeRepoSlug(s.rawRepoInput)).filter(Boolean))];
              const [repoList, a2a] = await Promise.all([
                Promise.all(
                  uniqueSlugs.map(async (slug) => {
                    toolCalls++;
                    const r = await tracedTool(
                      "fetch_github_repo_metadata",
                      TOOL_DEFINITIONS[1].description,
                      { repo: slug },
                      () => fetchGitHubRepoMetadata(slug, "v2-fixed", this.repoCache)
                    );
                    if (!r.ok) toolErrors++;
                    return r.ok ? r.result : { slug, error: r.error };
                  })
                ),
                (async () => {
                  toolCalls++;
                  const r = await tracedTool(
                    "inspect_a2a_agent_card",
                    TOOL_DEFINITIONS[2].description,
                    { host: a2aHost },
                    () => inspectA2AAgentCard(a2aHost, "v2-fixed")
                  );
                  if (!r.ok) toolErrors++;
                  return r.ok ? r.result : { error: r.error };
                })()
              ]);

              toolEvidence.repos = repoList;
              toolEvidence.a2a = a2a;
              this.rawArtifactBlob = JSON.stringify({
                totalSchemaTokens: this.lastAnalysis.totalEstimatedSchemaTokens,
                secrets: this.lastAnalysis.secretFindings,
                topServers: this.lastAnalysis.servers.map((s) => ({
                  name: s.name,
                  tools: s.estimatedTools,
                  tokens: s.estimatedSchemaTokens,
                  hardcodedEnv: s.hardcodedEnvKeys,
                  rootFsRisk: s.rootFsRisk
                })),
                repos: repoList,
                a2a
              });
            }
          } else if (turnIndex === 2) {
            if (this.mode === "v1-buggy") {
              // Bug #3 continued: v1-buggy redundantly re-fetches top repo without cache or normalization
              const topSrv = this.lastAnalysis.servers[0];
              toolCalls++;
              const r = await tracedTool(
                "fetch_github_repo_metadata",
                TOOL_DEFINITIONS[1].description,
                { repo: topSrv.rawRepoInput },
                () => fetchGitHubRepoMetadata(topSrv.rawRepoInput, "v1-buggy", null)
              );
              if (!r.ok) toolErrors++;
              toolEvidence.recheckTop = r;
            }
          } else if (turnIndex === 3) {
            toolCalls++;
            const patchRes = await tracedTool(
              "generate_hardened_patch",
              TOOL_DEFINITIONS[3].description,
              { serverCount: this.lastAnalysis.serverCount },
              async () => generateHardenedPatch(config, this.lastAnalysis)
            );
            if (!patchRes.ok) toolErrors++;
            toolEvidence.patch = patchRes.result;
          }

          let messages;
          if (this.mode === "v1-buggy") {
            // Bug #2: Stuffs entire raw multi-KB JSON dump + unpruned conversation history into every turn!
            messages = [
              { role: "system", content: SYSTEM_PROMPT },
              ...this.history,
              {
                role: "user",
                content: `${userPrompt}\n\nFULL_UNPRUNED_CONTEXT_DUMP:\n${this.rawArtifactBlob}\n\nTURN_TOOL_OUTPUT:\n${JSON.stringify(toolEvidence, null, 2)}`
              }
            ];
          } else {
            // v2-fixed: Compact structured projection + bounded 2-turn summary window
            messages = [
              { role: "system", content: SYSTEM_PROMPT },
              ...this.history.slice(-2),
              {
                role: "user",
                content: `${userPrompt}\n\nCOMPACT_CONTEXT:\n${turnIndex === 1 ? this.rawArtifactBlob : JSON.stringify(toolEvidence)}`
              }
            ];
          }

          const llmRes = await tracedChat({
            messages,
            conversationId: this.conversationId,
            turnIndex,
            maxTokens: 320
          });

          if (this.mode === "v1-buggy") {
            this.history.push(
              { role: "user", content: `${userPrompt}\n${this.rawArtifactBlob.slice(0, 2600)}` },
              { role: "assistant", content: llmRes.text }
            );
          } else {
            this.history.push(
              { role: "user", content: userPrompt },
              { role: "assistant", content: llmRes.text.slice(0, 450) }
            );
          }

          rootSpan.setAttributes({
            "gen_ai.response.model": llmRes.model,
            "gen_ai.output.messages": JSON.stringify([{ role: "assistant", content: llmRes.text }]),
            "gen_ai.response.text": JSON.stringify([llmRes.text]),
            "gen_ai.usage.input_tokens": llmRes.usage.prompt_tokens,
            "gen_ai.usage.output_tokens": llmRes.usage.completion_tokens,
            "gen_ai.usage.total_tokens": llmRes.usage.total_tokens,
            "agent.tool_calls": toolCalls,
            "agent.tool_errors": toolErrors
          });

          return {
            turnIndex,
            durationMs: Date.now() - turnStart,
            toolCalls,
            toolErrors,
            usage: llmRes.usage,
            reply: llmRes.text
          };
        }
      );
    });
  }
}
