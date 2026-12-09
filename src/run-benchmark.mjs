import fs from "node:fs";
import path from "node:path";
import { Sentry } from "./instrument.mjs";
import { MCPAuditAgent } from "./agent.mjs";
import { SAMPLE_CONFIGS } from "../samples/configs.mjs";

const TURNS = [
  "Audit this .mcp.json for security risks, leaked secrets, and context-window token bloat.",
  "Which single MCP server is burning the most context tokens, and how should I prune or replace it?",
  "Summarize the hardened minimal .mcp.json patch and exact token savings."
];

const modeArg = process.argv.find((a) => a.startsWith("--mode="))?.split("=")[1] || "v2-fixed";
const runStamp = Date.now().toString(36);

async function runSuite(mode) {
  const results = [];
  for (const sample of SAMPLE_CONFIGS) {
    const conversationId = `conv_${mode}_${sample.id}_${runStamp}`;
    const agent = new MCPAuditAgent({
      mode,
      conversationId,
      user: sample.user
    });
    console.log(`\n[${mode}] Conversation ${conversationId} (${sample.user.username})`);
    const turnMetrics = [];
    for (let i = 0; i < TURNS.length; i++) {
      const m = await agent.runTurn({
        turnIndex: i + 1,
        userPrompt: TURNS[i],
        config: sample.config,
        a2aHost: sample.a2aHost
      });
      console.log(
        `  Turn ${m.turnIndex}: ${m.durationMs}ms | tools=${m.toolCalls} (err=${m.toolErrors}) | tokens=${m.usage.prompt_tokens} in / ${m.usage.completion_tokens} out`
      );
      turnMetrics.push(m);
    }
    results.push({ conversationId, sampleId: sample.id, turns: turnMetrics });
  }

  const allTurns = results.flatMap((r) => r.turns);
  const totalCalls = allTurns.reduce((s, t) => s + t.toolCalls, 0);
  const totalErrors = allTurns.reduce((s, t) => s + t.toolErrors, 0);
  const totalIn = allTurns.reduce((s, t) => s + t.usage.prompt_tokens, 0);
  const totalOut = allTurns.reduce((s, t) => s + t.usage.completion_tokens, 0);
  const avgDurationMs = Math.round(allTurns.reduce((s, t) => s + t.durationMs, 0) / allTurns.length);

  const summary = {
    mode,
    conversations: results.length,
    turns: allTurns.length,
    totalToolCalls: totalCalls,
    totalToolErrors: totalErrors,
    toolErrorRatePct: totalCalls ? Number(((totalErrors / totalCalls) * 100).toFixed(1)) : 0,
    totalInputTokens: totalIn,
    totalOutputTokens: totalOut,
    avgInputTokensPerTurn: Math.round(totalIn / allTurns.length),
    avgDurationMs,
    results
  };

  console.log(`\n=== SUMMARY (${mode}) ===`);
  console.log(
    JSON.stringify(
      {
        mode: summary.mode,
        conversations: summary.conversations,
        turns: summary.turns,
        totalToolCalls: summary.totalToolCalls,
        totalToolErrors: summary.totalToolErrors,
        toolErrorRatePct: summary.toolErrorRatePct,
        totalInputTokens: summary.totalInputTokens,
        avgInputTokensPerTurn: summary.avgInputTokensPerTurn,
        avgDurationMs: summary.avgDurationMs
      },
      null,
      2
    )
  );
  return summary;
}

const outPath = path.resolve(process.cwd(), `benchmark-${modeArg}.json`);
const summary = await runSuite(modeArg);
fs.writeFileSync(outPath, JSON.stringify(summary, null, 2));
console.log(`Saved benchmark report -> ${outPath}`);

await Sentry.flush(8000);
console.log("Sentry traces flushed cleanly.");
