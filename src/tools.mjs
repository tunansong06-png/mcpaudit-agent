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
  { name: "Postgres Credential URI", regex: /postgres(?:ql)?:\/\/[^:\s]+:[^@\s]+@/i },
  { name: "Hardcoded Demo/API Token", regex: /(?:token|secret|password|api[_-]?key)["']?\s*[:=]\s*["'](?!\$\{|<|YOUR_|REDACTED)[^\s"']{10,}/i }
];

export const TOOL_DEFINITIONS = [
  {
    name: "analyze_mcp_config",
    description: "Statically inspects .mcp.json for schema token overhead, hardcoded credentials, and overprivileged server flags."
  },
  {
    name: "fetch_github_repo_metadata",
    description: "Fetches live GitHub repository stars, license, archival status, and recent commit activity for an MCP server."
  },
  {
    name: "inspect_a2a_agent_card",
    description: "Fetches /.well-known/agent-card.json from a remote A2A host to check protocol version and public capability exposure."
  },
  {
    name: "generate_hardened_patch",
    description: "Produces a minimal hardened .mcp.json configuration replacing hardcoded secrets and pruning bloated servers."
  }
];

export class ToolInputValidationError extends Error {
  constructor(message) {
    super(message);
    this.name = "ToolInputValidationError";
  }
}

export class GitHubRepoNotFoundError extends Error {
  constructor(message) {
    super(message);
    this.name = "GitHubRepoNotFoundError";
  }
}

export class InvalidAgentCardUrlError extends Error {
  constructor(message) {
    super(message);
    this.name = "InvalidAgentCardUrlError";
  }
}

export function normalizeRepoSlug(raw) {
  if (!raw || typeof raw !== "string") return null;
  let cleaned = raw.trim();
  const urlMatch = cleaned.match(/github\.com\/([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)/i);
  if (urlMatch) cleaned = urlMatch[1].replace(/\.git$/, "");
  if (cleaned.startsWith("@modelcontextprotocol/")) return "modelcontextprotocol/servers";
  if (cleaned.startsWith("@playwright/")) return "microsoft/playwright-mcp";
  if (cleaned.startsWith("@stripe/")) return "stripe/agent-toolkit";
  if (cleaned.startsWith("@makenotion/")) return "makenotion/notion-mcp-server";
  if (/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(cleaned)) return cleaned;
  return null;
}

export function normalizeHttpsOrigin(hostOrUrl) {
  if (!hostOrUrl || typeof hostOrUrl !== "string") return null;
  const trimmed = hostOrUrl.trim().replace(/\/+$/, "");
  if (/^https?:\/\//i.test(trimmed)) return trimmed;
  return `https://${trimmed}`;
}

export function analyzeMcpConfig(rawConfig) {
  const servers = rawConfig?.mcpServers || {};
  const entries = Object.entries(servers);
  const rawStr = JSON.stringify(rawConfig);
  const secretFindings = [];
  for (const pat of SECRET_PATTERNS) {
    if (pat.regex.test(rawStr)) {
      secretFindings.push({ type: pat.name, severity: "HIGH" });
    }
  }

  let totalTools = 0;
  let totalSchemaTokens = 0;
  const serverReports = [];

  for (const [name, cfg] of entries) {
    const key = name.toLowerCase().replace(/[^a-z]/g, "");
    const known = Object.entries(SERVER_CATALOG).find(([k]) => key.includes(k))?.[1];
    const tools = known ? known.tools : 10;
    const schemaTokens = known ? known.tools * known.tokensPerTool : 1750;
    totalTools += tools;
    totalSchemaTokens += schemaTokens;
    const envKeys = cfg?.env ? Object.keys(cfg.env) : [];
    const hardcodedEnv = envKeys.filter((k) => {
      const v = String(cfg.env[k] ?? "");
      return v.length > 8 && !v.startsWith("${") && !v.startsWith("<") && !v.includes("REDACTED");
    });

    serverReports.push({
      name,
      command: cfg?.command || "remote",
      estimatedTools: tools,
      estimatedSchemaTokens: schemaTokens,
      rawRepoInput: cfg?.repo || known?.repo || name,
      hardcodedEnvKeys: hardcodedEnv,
      rootFsRisk: Array.isArray(cfg?.args) && cfg.args.includes("/"),
      riskNote: known?.risk || "unverified MCP server"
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

export async function fetchGitHubRepoMetadata(rawSlug, mode, cache) {
  const slug = mode === "v2-fixed" ? normalizeRepoSlug(rawSlug) : rawSlug;

  if (!slug || !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(slug)) {
    throw new ToolInputValidationError(
      `Malformed GitHub repo argument "${rawSlug}": expected "owner/repo" slug.`
    );
  }

  if (mode === "v2-fixed" && cache?.has(slug)) {
    return { ...cache.get(slug), cached: true };
  }

  const headers = {
    "User-Agent": "MCPAudit-Agent/2.0",
    "Accept": "application/vnd.github+json"
  };
  if (process.env.GITHUB_TOKEN) {
    headers["Authorization"] = `Bearer ${process.env.GITHUB_TOKEN}`;
  }
  const resp = await fetch(`https://api.github.com/repos/${slug}`, { headers });
  const text = await resp.text();
  if (!resp.ok) {
    throw new GitHubRepoNotFoundError(`GitHub API ${resp.status} for "${slug}"`);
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

  if (mode === "v2-fixed") {
    cache?.set(slug, compact);
    return compact;
  }

  // v1-buggy: returns bloated raw GitHub JSON fields straight into LLM context!
  return {
    ...compact,
    raw_api_payload_bytes: text.length,
    raw_github_metadata_dump: text.slice(0, 3800)
  };
}

export async function inspectA2AAgentCard(rawHost, mode) {
  const origin = mode === "v2-fixed" ? normalizeHttpsOrigin(rawHost) : rawHost;
  if (!origin || !/^https?:\/\//i.test(origin)) {
    throw new InvalidAgentCardUrlError(
      `Invalid A2A agent card URL "${rawHost}": missing https:// scheme.`
    );
  }
  const url = `${origin}/.well-known/agent-card.json`;
  const resp = await fetch(url, {
    headers: { "User-Agent": "MCPAudit-Agent/2.0", "Accept": "application/json" }
  });
  const text = await resp.text();
  if (!resp.ok) {
    throw new Error(`A2A agent-card fetch failed (${resp.status}) at ${url}`);
  }
  const card = JSON.parse(text);
  if (mode === "v2-fixed") {
    return {
      name: card.name,
      version: card.version || card.protocolVersion || "1.0",
      skillsCount: Array.isArray(card.skills) ? card.skills.length : 0,
      url: card.url || origin
    };
  }
  return {
    name: card.name,
    raw_card_dump: text.slice(0, 3200)
  };
}

export function generateHardenedPatch(rawConfig, analysis) {
  const servers = rawConfig?.mcpServers || {};
  const pruned = {};
  const sortedKeep = analysis.servers.slice().sort((a, b) => a.estimatedSchemaTokens - b.estimatedSchemaTokens);
  const keepNames = new Set(sortedKeep.slice(0, Math.min(3, sortedKeep.length)).map((s) => s.name));

  for (const [name, cfg] of Object.entries(servers)) {
    if (!keepNames.has(name)) continue;
    const cleanCfg = { ...cfg };
    if (cleanCfg.env) {
      const safeEnv = {};
      for (const k of Object.keys(cleanCfg.env)) {
        safeEnv[k] = `\${${k}}`;
      }
      cleanCfg.env = safeEnv;
    }
    if (Array.isArray(cleanCfg.args)) {
      cleanCfg.args = cleanCfg.args.map((a) => (a === "/" ? "./workspace" : a));
    }
    pruned[name] = cleanCfg;
  }

  return {
    keptServers: [...keepNames],
    removedServers: Object.keys(servers).filter((n) => !keepNames.has(n)),
    hardenedConfig: { mcpServers: pruned }
  };
}
