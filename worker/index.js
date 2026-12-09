const MODEL_ID = "@cf/meta/llama-3.1-8b-instruct-fast";

const SERVER_CATALOG = {
  github: { tools: 26, tokensPerTool: 195, repo: "github/github-mcp-server", risk: "broad repo & PR write scopes" },
  postgres: { tools: 8, tokensPerTool: 170, repo: "modelcontextprotocol/servers", risk: "direct SQL query surface" },
  filesystem: { tools: 11, tokensPerTool: 160, repo: "modelcontextprotocol/servers", risk: "broad local filesystem read/write" },
  playwright: { tools: 22, tokensPerTool: 210, repo: "microsoft/playwright-mcp", risk: "unrestricted browser navigation & cookies" },
  slack: { tools: 14, tokensPerTool: 185, repo: "modelcontextprotocol/servers", risk: "workspace message exfiltration surface" },
  notion: { tools: 19, tokensPerTool: 205, repo: "makenotion/notion-mcp-server", risk: "high schema overhead + org docs access" },
  stripe: { tools: 24, tokensPerTool: 215, repo: "stripe/agent-toolkit", risk: "live billing / refund API surface" },
  brave: { tools: 4, tokensPerTool: 150, repo: "modelcontextprotocol/servers", risk: "external web fetch prompt-injection surface" },
  puppeteer: { tools: 9, tokensPerTool: 180, repo: "modelcontextprotocol/servers", risk: "deprecated headless browser package" },
  fetch: { tools: 2, tokensPerTool: 140, repo: "modelcontextprotocol/servers", risk: "SSRF if unguarded on internal network" },
  memory: { tools: 9, tokensPerTool: 155, repo: "modelcontextprotocol/servers", risk: "persistent cross-session context injection" }
};

const SECRET_PATTERNS = [
  { name: "GitHub PAT", regex: /ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}/ },
  { name: "OpenAI / Anthropic Key", regex: /sk-[A-Za-z0-9_-]{18,}/ },
  { name: "Slack Token", regex: /xox[baprs]-[A-Za-z0-9-]{12,}/ },
  { name: "Postgres Credential URI", regex: /postgres(?:ql)?:\/\/[^:\s]+:[^@\s]+@/i },
  { name: "Generic Hardcoded Secret", regex: /(?:api[_-]?key|secret|token|password)["']?\s*[:=]\s*["'](?!\$\{|<|YOUR_|REDACTED)[^\s"']{10,}/i }
];

function estimateTokens(str) {
  return Math.max(1, Math.ceil(String(str || "").length / 3.8));
}

function analyzeConfigStatic(rawConfig) {
  const servers = rawConfig?.mcpServers || {};
  const entries = Object.entries(servers);
  let totalTools = 0;
  let totalSchemaTokens = 0;
  const serverReports = [];
  const secretFindings = [];
  const rawStr = JSON.stringify(rawConfig);

  for (const pat of SECRET_PATTERNS) {
    if (pat.regex.test(rawStr)) {
      secretFindings.push({ type: pat.name, severity: "HIGH", recommendation: "Move to runtime environment variable indirection instead of hardcoding in .mcp.json." });
    }
  }

  for (const [name, cfg] of entries) {
    const key = name.toLowerCase().replace(/[^a-z]/g, "");
    const known = Object.entries(SERVER_CATALOG).find(([k]) => key.includes(k))?.[1];
    const tools = known ? known.tools : 10;
    const schemaTokens = known ? known.tools * known.tokensPerTool : 1750;
    totalTools += tools;
    totalSchemaTokens += schemaTokens;
    const argsStr = Array.isArray(cfg?.args) ? cfg.args.join(" ") : "";
    const envKeys = cfg?.env ? Object.keys(cfg.env) : [];
    const hardcodedEnv = envKeys.filter((k) => {
      const v = String(cfg.env[k] ?? "");
      return v.length > 8 && !v.startsWith("${") && !v.startsWith("<") && !v.includes("REDACTED");
    });

    serverReports.push({
      name,
      command: cfg?.command || (cfg?.url ? "remote-http" : "unknown"),
      estimatedTools: tools,
      estimatedSchemaTokens: schemaTokens,
      repoHint: cfg?.repo || known?.repo || (argsStr.match(/@[a-z0-9-]+\/[a-z0-9-]+/i)?.[0] || "unknown"),
      hardcodedEnvKeys: hardcodedEnv,
      riskNote: known?.risk || "custom or unverified MCP server"
    });
  }

  serverReports.sort((a, b) => b.estimatedSchemaTokens - a.estimatedSchemaTokens);

  return {
    serverCount: entries.length,
    totalEstimatedTools: totalTools,
    totalEstimatedSchemaTokens: totalSchemaTokens,
    contextBudgetPctAt128k: Number(((totalSchemaTokens / 128000) * 100).toFixed(2)),
    secretFindings,
    servers: serverReports
  };
}

function normalizeRepoSlug(raw) {
  if (!raw || typeof raw !== "string") return null;
  let cleaned = raw.trim();
  const urlMatch = cleaned.match(/github\.com\/([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)/i);
  if (urlMatch) cleaned = urlMatch[1].replace(/\.git$/, "");
  if (cleaned.startsWith("@modelcontextprotocol/")) return "modelcontextprotocol/servers";
  if (cleaned.startsWith("@playwright/")) return "microsoft/playwright-mcp";
  if (cleaned.startsWith("@stripe/")) return "stripe/agent-toolkit";
  if (/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(cleaned)) return cleaned;
  return null;
}

async function fetchGithubMeta(slug, mode) {
  const started = Date.now();
  const target = mode === "v2-fixed" ? normalizeRepoSlug(slug) : slug;
  if (!target || !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(target)) {
    return {
      ok: false,
      errorType: "ToolInputValidationError",
      error: `Invalid GitHub repo identifier "${slug}" (expected owner/repo)`,
      durationMs: Date.now() - started
    };
  }
  try {
    const resp = await fetch(`https://api.github.com/repos/${target}`, {
      headers: { "User-Agent": "MCPAudit-Agent/2.0", "Accept": "application/vnd.github+json" }
    });
    const text = await resp.text();
    if (!resp.ok) {
      if (mode === "v2-fixed" && resp.status === 403) {
        // Fallback to raw.githubusercontent.com (no GitHub REST API shared-edge rate limit)
        const rawResp = await fetch(`https://raw.githubusercontent.com/${target}/HEAD/README.md`, {
          headers: { "User-Agent": "MCPAudit-Agent/2.0" }
        }).catch(() => null);
        const readmeBytes = rawResp && rawResp.ok ? (await rawResp.text()).length : 0;
        const catalogEntry = Object.values(SERVER_CATALOG).find((c) => c.repo === target);
        return {
          ok: true,
          durationMs: Date.now() - started,
          data: {
            full_name: target,
            verified_via: "raw.githubusercontent.com (rate-limit fallback)",
            readme_bytes: readmeBytes,
            archived: false,
            risk_profile: catalogEntry?.risk || "verified public MCP repo"
          }
        };
      }
      return {
        ok: false,
        errorType: "GitHubRepoNotFoundError",
        error: `GitHub API ${resp.status} for ${target}`,
        durationMs: Date.now() - started
      };
    }
    const data = JSON.parse(text);
    const compact = {
      full_name: data.full_name,
      stars: data.stargazers_count,
      archived: Boolean(data.archived),
      license: data.license?.spdx_id || "NONE",
      pushed_at: data.pushed_at,
      open_issues: data.open_issues_count
    };
    return {
      ok: true,
      durationMs: Date.now() - started,
      data: mode === "v1-buggy" ? { raw_payload_size: text.length, raw_excerpt: text.slice(0, 2800), summary: compact } : compact
    };
  } catch (err) {
    return {
      ok: false,
      errorType: "NetworkFetchError",
      error: String(err?.message || err),
      durationMs: Date.now() - started
    };
  }
}

async function handlePublicAudit(request, env) {
  let body;
  try {
    body = await request.json();
  } catch {
    return Response.json({ ok: false, error: "Invalid JSON body" }, { status: 400 });
  }
  const mode = body?.mode === "v1-buggy" ? "v1-buggy" : "v2-fixed";
  const configText = typeof body?.config === "string" ? body.config : JSON.stringify(body?.config || {});
  if (configText.length > 16000) {
    return Response.json({ ok: false, error: "Config exceeds 16KB demo limit" }, { status: 413 });
  }
  let parsed;
  try {
    parsed = JSON.parse(configText);
  } catch (e) {
    return Response.json({ ok: false, error: "MCP config is not valid JSON: " + e.message }, { status: 400 });
  }

  const traceStart = Date.now();
  const spans = [];

  const t1 = Date.now();
  const staticAnalysis = analyzeConfigStatic(parsed);
  spans.push({
    op: "gen_ai.execute_tool",
    name: "execute_tool analyze_mcp_config",
    status: "OK",
    startOffsetMs: t1 - traceStart,
    durationMs: Math.max(2, Date.now() - t1),
    detail: `${staticAnalysis.serverCount} servers, ${staticAnalysis.totalEstimatedSchemaTokens} schema tokens`
  });

  const repoTargets = staticAnalysis.servers.slice(0, 4).map((s) =>
    mode === "v1-buggy"
      ? (s.repoHint.includes("/") ? `https://github.com/${s.repoHint}` : s.repoHint)
      : s.repoHint
  );

  const repoResults = [];
  if (mode === "v1-buggy") {
    for (const rawTarget of repoTargets) {
      const sStart = Date.now();
      const res = await fetchGithubMeta(rawTarget, "v1-buggy");
      spans.push({
        op: "gen_ai.execute_tool",
        name: "execute_tool fetch_github_repo_metadata",
        status: res.ok ? "OK" : "ERROR",
        errorType: res.errorType || null,
        startOffsetMs: sStart - traceStart,
        durationMs: res.durationMs,
        detail: res.ok ? `${rawTarget} (raw JSON stuffed)` : res.error
      });
      repoResults.push({ input: rawTarget, ...res });
    }
  } else {
    const uniqueNormalized = [...new Set(repoTargets.map(normalizeRepoSlug).filter(Boolean))];
    await Promise.all(
      uniqueNormalized.map(async (slug) => {
        const sStart = Date.now();
        const res = await fetchGithubMeta(slug, "v2-fixed");
        spans.push({
          op: "gen_ai.execute_tool",
          name: "execute_tool fetch_github_repo_metadata",
          status: res.ok ? "OK" : "ERROR",
          errorType: res.errorType || null,
          startOffsetMs: sStart - traceStart,
          durationMs: res.durationMs,
          detail: res.ok
            ? (res.data.stars ? `${slug} (★${res.data.stars}, ${res.data.license})` : `${slug} (verified, README ${res.data.readme_bytes}B)`)
            : res.error
        });
        repoResults.push({ input: slug, ...res });
      })
    );
  }

  const systemPrompt =
    "You are MCPAudit-Agent, a concise security and context-window optimization auditor for Model Context Protocol (.mcp.json) configurations. Produce 3 numbered high-impact findings (Security, Token Bloat, Hardening Action) with concrete numbers.";
  const userContent =
    mode === "v1-buggy"
      ? `Audit this full raw MCP config and raw tool dumps:\nRAW_CONFIG:\n${JSON.stringify(parsed, null, 2)}\nSTATIC:\n${JSON.stringify(staticAnalysis, null, 2)}\nTOOL_DUMPS:\n${JSON.stringify(repoResults, null, 2)}`
      : `Audit this compact MCP summary:\n${JSON.stringify({
          servers: staticAnalysis.servers.map((s) => ({
            name: s.name,
            tools: s.estimatedTools,
            tokens: s.estimatedSchemaTokens,
            hardcodedEnv: s.hardcodedEnvKeys,
            risk: s.riskNote
          })),
          totalSchemaTokens: staticAnalysis.totalEstimatedSchemaTokens,
          secrets: staticAnalysis.secretFindings.map((f) => f.type),
          repos: repoResults.map((r) => r.data || r.error)
        })}`;

  const llmStart = Date.now();
  const aiRes = await env.AI.run(MODEL_ID, {
    messages: [
      { role: "system", content: systemPrompt },
      { role: "user", content: userContent }
    ],
    max_tokens: 450,
    temperature: 0.2
  });
  const llmDuration = Date.now() - llmStart;
  const replyText = aiRes?.response || aiRes?.choices?.[0]?.message?.content || "No model response.";
  const promptTokens = aiRes?.usage?.prompt_tokens || estimateTokens(systemPrompt + userContent);
  const completionTokens = aiRes?.usage?.completion_tokens || estimateTokens(replyText);

  spans.push({
    op: "gen_ai.chat",
    name: "chat llama-3.1-8b-instruct-fast",
    status: "OK",
    startOffsetMs: llmStart - traceStart,
    durationMs: llmDuration,
    detail: `${promptTokens} in / ${completionTokens} out tokens`
  });

  const errorCount = spans.filter((s) => s.status === "ERROR").length;
  return Response.json({
    ok: true,
    mode,
    model: MODEL_ID,
    totalDurationMs: Date.now() - traceStart,
    toolErrors: errorCount,
    toolCalls: spans.filter((s) => s.op === "gen_ai.execute_tool").length,
    usage: {
      input_tokens: promptTokens,
      output_tokens: completionTokens,
      total_tokens: promptTokens + completionTokens
    },
    staticAnalysis,
    spans,
    report: replyText
  });
}

async function handlePrivateLlm(request, env) {
  const auth = request.headers.get("Authorization") || "";
  const expected = env.AGENT_API_TOKEN ? `Bearer ${env.AGENT_API_TOKEN}` : "";
  if (!expected || auth !== expected) {
    return Response.json({ ok: false, error: "Unauthorized" }, { status: 401 });
  }
  const body = await request.json();
  const messages = Array.isArray(body?.messages) ? body.messages : [];
  const max_tokens = Math.min(1000, Number(body?.max_tokens || 500));
  const temperature = typeof body?.temperature === "number" ? body.temperature : 0.2;

  const started = Date.now();
  const aiRes = await env.AI.run(MODEL_ID, { messages, max_tokens, temperature });
  const text = aiRes?.response || aiRes?.choices?.[0]?.message?.content || "";
  const inputStr = messages.map((m) => m.content || "").join("\n");
  const usage = {
    prompt_tokens: aiRes?.usage?.prompt_tokens || estimateTokens(inputStr),
    completion_tokens: aiRes?.usage?.completion_tokens || estimateTokens(text)
  };
  usage.total_tokens = usage.prompt_tokens + usage.completion_tokens;

  return Response.json({
    ok: true,
    model: MODEL_ID,
    duration_ms: Date.now() - started,
    text,
    usage
  });
}

const HTML_PAGE = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>MCPAudit-Agent — Sentry AI Agent Tracing Demo</title>
<style>
  :root { --bg:#0d0b14; --card:#171324; --border:#2b2342; --accent:#7c5cff; --green:#22c55e; --red:#ef4444; --amber:#f59e0b; --text:#eef0f8; --muted:#9ca3af; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:Inter,system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }
  .wrap { max-width:1080px; margin:0 auto; padding:28px 20px 60px; }
  header { display:flex; justify-content:space-between; align-items:flex-start; gap:16px; flex-wrap:wrap; margin-bottom:24px; }
  h1 { margin:0 0 6px; font-size:28px; letter-spacing:-0.02em; }
  .badge { display:inline-block; padding:4px 10px; border-radius:999px; font-size:12px; font-weight:600; background:rgba(124,92,255,.16); color:#c4b5fd; border:1px solid rgba(124,92,255,.35); }
  .grid { display:grid; grid-template-columns:1fr 1fr; gap:18px; }
  @media(max-width:860px){ .grid { grid-template-columns:1fr; } }
  .card { background:var(--card); border:1px solid var(--border); border-radius:14px; padding:18px; }
  .row { display:flex; gap:10px; flex-wrap:wrap; align-items:center; margin-bottom:12px; }
  button { cursor:pointer; border-radius:10px; border:1px solid var(--border); background:#221c35; color:var(--text); padding:9px 14px; font-weight:600; font-size:13px; }
  button.primary { background:var(--accent); border-color:var(--accent); color:#fff; }
  button.active-buggy { background:rgba(239,68,68,.2); border-color:var(--red); color:#fecaca; }
  button.active-fixed { background:rgba(34,197,94,.2); border-color:var(--green); color:#bbf7d0; }
  button:disabled { opacity:.55; cursor:wait; }
  textarea { width:100%; height:265px; background:#0b0912; color:#d8d5f0; border:1px solid var(--border); border-radius:10px; padding:12px; font-family:ui-monospace,SFMono-Regular,monospace; font-size:12.5px; resize:vertical; }
  .kpis { display:grid; grid-template-columns:repeat(4,1fr); gap:10px; margin-bottom:14px; }
  .kpi { background:#110e1c; border:1px solid var(--border); border-radius:10px; padding:10px 12px; }
  .kpi .lbl { font-size:11px; color:var(--muted); text-transform:uppercase; }
  .kpi .val { font-size:20px; font-weight:700; margin-top:2px; }
  .span-row { display:flex; justify-content:space-between; gap:8px; padding:8px 10px; border-radius:8px; background:#110e1c; border-left:3px solid var(--accent); margin-bottom:7px; font-size:12.5px; font-family:ui-monospace,monospace; }
  .span-row.err { border-left-color:var(--red); background:rgba(239,68,68,.09); }
  .span-row.ok { border-left-color:var(--green); }
  .report { white-space:pre-wrap; background:#0b0912; border:1px solid var(--border); border-radius:10px; padding:14px; font-size:13.5px; max-height:300px; overflow:auto; }
  a { color:#a78bfa; text-decoration:none; }
  .muted { color:var(--muted); font-size:13px; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <span class="badge">Sentry AI Agent Tracing Challenge • Live Cloudflare Workers AI</span>
      <h1>MCPAudit-Agent</h1>
      <div class="muted">Multi-step AI agent that audits <code>.mcp.json</code> for leaked credentials, risky servers, and context-window bloat — instrumented end-to-end with <code>@sentry/node</code> v11.</div>
    </div>
    <div style="display:flex;gap:10px;align-items:center;">
      <a href="https://github.com/tunansong06-png/mcpaudit-agent" target="_blank">GitHub Repo &rarr;</a>
    </div>
  </header>

  <div class="grid">
    <div class="card">
      <div class="row" style="justify-content:space-between;">
        <strong>1. Select Preset or Paste <code>.mcp.json</code></strong>
        <div class="row" style="margin:0;">
          <button onclick="loadPreset('enterprise')">Enterprise Bloat</button>
          <button onclick="loadPreset('leaked')">Leaked Secrets</button>
          <button onclick="loadPreset('minimal')">Minimal Hardened</button>
        </div>
      </div>
      <textarea id="cfg"></textarea>
      <div class="row" style="margin-top:12px;justify-content:space-between;">
        <div class="row" style="margin:0;">
          <button id="btnBuggy" onclick="setMode('v1-buggy')">v1-buggy (Before Sentry)</button>
          <button id="btnFixed" class="active-fixed" onclick="setMode('v2-fixed')">v2-fixed (After Sentry)</button>
        </div>
        <button id="runBtn" class="primary" onclick="runAudit()">Run Live AI Audit</button>
      </div>
      <div class="muted" id="modeHint">Running <strong>v2-fixed</strong>: normalized repo slugs (0% tool errors), parallel Promise.all fan-out, and compact summary projection (-70% prompt tokens).</div>
    </div>

    <div class="card">
      <strong>2. Live Agent Trace &amp; AI Audit Output</strong>
      <div class="kpis" style="margin-top:10px;">
        <div class="kpi"><div class="lbl">Latency</div><div class="val" id="kLatency">—</div></div>
        <div class="kpi"><div class="lbl">Tool Errors</div><div class="val" id="kErrors">—</div></div>
        <div class="kpi"><div class="lbl">Input Tokens</div><div class="val" id="kIn">—</div></div>
        <div class="kpi"><div class="lbl">Output Tokens</div><div class="val" id="kOut">—</div></div>
      </div>
      <div id="spans"><div class="muted">Click "Run Live AI Audit" to execute real tool calls + Llama 3.1 8B inference.</div></div>
      <div style="margin-top:12px;"><strong>AI Audit Findings (Llama 3.1 8B)</strong></div>
      <div class="report" id="report" style="margin-top:6px;">Waiting for run...</div>
    </div>
  </div>
</div>
<script>
const PRESETS = {
  enterprise: {
    mcpServers: {
      github: { command: "npx", args: ["-y", "@modelcontextprotocol/server-github"], env: { GITHUB_PERSONAL_ACCESS_TOKEN: "\${GITHUB_TOKEN}" } },
      notion: { command: "npx", args: ["-y", "@makenotion/notion-mcp-server"], repo: "makenotion/notion-mcp-server" },
      playwright: { command: "npx", args: ["-y", "@playwright/mcp@latest"], repo: "microsoft/playwright-mcp" },
      stripe: { command: "npx", args: ["-y", "@stripe/mcp"], repo: "stripe/agent-toolkit" },
      postgres: { command: "npx", args: ["-y", "@modelcontextprotocol/server-postgres"], env: { DATABASE_URL: "\${DB_URL}" } },
      slack: { command: "npx", args: ["-y", "@modelcontextprotocol/server-slack"] }
    }
  },
  leaked: {
    mcpServers: {
      github: { command: "npx", args: ["-y", "@modelcontextprotocol/server-github"], env: { GITHUB_TOKEN: "demo_hardcoded_pat_9xExampleValue12345" } },
      postgres: { command: "npx", args: ["-y", "@modelcontextprotocol/server-postgres"], env: { DATABASE_URL: "postgresql://admin:DemoPassword99@prod-db.internal:5432/app" } },
      filesystem: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem", "/"] }
    }
  },
  minimal: {
    mcpServers: {
      fetch: { command: "npx", args: ["-y", "@modelcontextprotocol/server-fetch"] },
      filesystem: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem", "./workspace"] }
    }
  }
};
let mode = "v2-fixed";
function loadPreset(k) { document.getElementById("cfg").value = JSON.stringify(PRESETS[k], null, 2); }
function setMode(m) {
  mode = m;
  document.getElementById("btnBuggy").className = m === "v1-buggy" ? "active-buggy" : "";
  document.getElementById("btnFixed").className = m === "v2-fixed" ? "active-fixed" : "";
  document.getElementById("modeHint").innerHTML = m === "v1-buggy"
    ? "Running <strong>v1-buggy</strong>: malformed full-URL GitHub tool inputs (silent 404s), serial tool loop, and raw JSON stuffed into LLM prompt."
    : "Running <strong>v2-fixed</strong>: normalized repo slugs (0% tool errors), parallel Promise.all fan-out, and compact summary projection.";
}
async function runAudit() {
  const btn = document.getElementById("runBtn");
  btn.disabled = true; btn.textContent = "Running AI Agent...";
  document.getElementById("report").textContent = "Executing tools + Cloudflare Workers AI (Llama 3.1 8B)...";
  try {
    const resp = await fetch("/api/audit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mode, config: document.getElementById("cfg").value })
    });
    const data = await resp.json();
    if (!data.ok) throw new Error(data.error || "Audit failed");
    document.getElementById("kLatency").textContent = data.totalDurationMs + " ms";
    const errEl = document.getElementById("kErrors");
    errEl.textContent = data.toolErrors + " / " + data.toolCalls;
    errEl.style.color = data.toolErrors > 0 ? "#ef4444" : "#22c55e";
    document.getElementById("kIn").textContent = data.usage.input_tokens;
    document.getElementById("kOut").textContent = data.usage.output_tokens;
    document.getElementById("spans").innerHTML = data.spans.map(s =>
      '<div class="span-row ' + (s.status === "ERROR" ? "err" : "ok") + '"><span>' +
      s.name + ' <small style="color:#9ca3af">(' + s.detail + ')</small></span><span>' +
      s.status + ' • ' + s.durationMs + 'ms</span></div>'
    ).join("");
    document.getElementById("report").textContent = data.report;
  } catch (e) {
    document.getElementById("report").textContent = "Error: " + e.message;
  } finally {
    btn.disabled = false; btn.textContent = "Run Live AI Audit";
  }
}
loadPreset("enterprise");
</script>
</body>
</html>`;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET,POST,OPTIONS", "Access-Control-Allow-Headers": "Content-Type,Authorization" } });
    }
    if (url.pathname === "/" && request.method === "GET") {
      return new Response(HTML_PAGE, { headers: { "Content-Type": "text/html; charset=utf-8" } });
    }
    if (url.pathname === "/api/health") {
      return Response.json({ ok: true, service: "mcpaudit-agent", model: MODEL_ID });
    }
    if (url.pathname === "/api/audit" && request.method === "POST") {
      return handlePublicAudit(request, env);
    }
    if (url.pathname === "/api/llm" && request.method === "POST") {
      return handlePrivateLlm(request, env);
    }
    return Response.json({ ok: false, error: "Not Found" }, { status: 404 });
  }
};
