import test from "node:test";
import assert from "node:assert/strict";
import {
  normalizeRepoSlug,
  normalizeHttpsOrigin,
  analyzeMcpConfig,
  generateHardenedPatch
} from "../src/tools.mjs";
import { SAMPLE_CONFIGS } from "../samples/configs.mjs";

test("normalizeRepoSlug converts full GitHub URLs and npm MCP packages", () => {
  assert.equal(normalizeRepoSlug("https://github.com/github/github-mcp-server"), "github/github-mcp-server");
  assert.equal(normalizeRepoSlug("@playwright/mcp@latest"), "microsoft/playwright-mcp");
  assert.equal(normalizeRepoSlug("@modelcontextprotocol/server-postgres"), "modelcontextprotocol/servers");
  assert.equal(normalizeRepoSlug("makenotion/notion-mcp-server"), "makenotion/notion-mcp-server");
  assert.equal(normalizeRepoSlug(""), null);
});

test("normalizeHttpsOrigin adds https scheme to bare hosts", () => {
  assert.equal(normalizeHttpsOrigin("openagentforum.com"), "https://openagentforum.com");
  assert.equal(normalizeHttpsOrigin("https://openagentforum.com/"), "https://openagentforum.com");
});

test("analyzeMcpConfig detects hardcoded secrets and schema token bloat", () => {
  const analysis = analyzeMcpConfig(SAMPLE_CONFIGS[1].config);
  assert.equal(analysis.serverCount, 4);
  assert.ok(analysis.secretFindings.length >= 2);
  assert.ok(analysis.totalEstimatedSchemaTokens > 5000);
  const fsServer = analysis.servers.find((s) => s.name === "filesystem");
  assert.equal(fsServer.rootFsRisk, true);
});

test("generateHardenedPatch removes hardcoded env values and root fs access", () => {
  const sample = SAMPLE_CONFIGS[1].config;
  const analysis = analyzeMcpConfig(sample);
  const patch = generateHardenedPatch(sample, analysis);
  const serialized = JSON.stringify(patch.hardenedConfig);
  assert.ok(!serialized.includes("DemoPassword99"));
  assert.ok(!serialized.includes("demo_hardcoded_pat"));
  assert.ok(!serialized.includes('["-y","@modelcontextprotocol/server-filesystem","/"]'));
});
