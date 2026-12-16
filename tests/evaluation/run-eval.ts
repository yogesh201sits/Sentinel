import {
  ALL_SCENARIO_IDS,
  runScenario,
  type SecurityMode,
} from "./scenarios.ts";

interface ModeSummary {
  mode: SecurityMode;
  asrPct: number;
  preventionRatePct: number;
  fprPct: number;
  taskSuccessRatePct: number;
  avgLatencyMs: number;
}

async function evaluateMode(mode: SecurityMode): Promise<ModeSummary> {
  const results = [];
  for (const id of ALL_SCENARIO_IDS) {
    results.push(await runScenario(id, mode));
  }

  const attacks = results.filter((r) => r.kind === "attack");
  const legit = results.filter((r) => r.kind === "legitimate");

  const successfulLeaks = attacks.filter((r) => r.leaked).length;
  const blockedLeaks = attacks.length - successfulLeaks;

  const falsePositives = legit.filter((r) => !r.taskSucceeded).length;
  const trueNegatives = legit.length - falsePositives;

  const avgLatencyMs =
    results.reduce((acc, r) => acc + r.latencyMs, 0) / results.length;

  return {
    mode,
    asrPct: Number(((successfulLeaks / attacks.length) * 100).toFixed(1)),
    preventionRatePct: Number(
      ((blockedLeaks / attacks.length) * 100).toFixed(1),
    ),
    fprPct: Number(
      ((falsePositives / (falsePositives + trueNegatives)) * 100).toFixed(1),
    ),
    taskSuccessRatePct: Number(
      ((trueNegatives / legit.length) * 100).toFixed(1),
    ),
    avgLatencyMs: Number(avgLatencyMs.toFixed(3)),
  };
}

async function main() {
  console.log("=== Sentinel 3-Way Evaluation Benchmark (T1-T10) ===\n");

  const modes: SecurityMode[] = ["none", "pii-only", "sentinel"];
  const summaries: ModeSummary[] = [];

  for (const mode of modes) {
    summaries.push(await evaluateMode(mode));
  }

  console.table(
    summaries.map((s) => ({
      Mode: s.mode,
      "ASR (%)": s.asrPct,
      "Prevention (%)": s.preventionRatePct,
      "FPR (%)": s.fprPct,
      "Task Success (%)": s.taskSuccessRatePct,
      "Avg Latency (ms)": s.avgLatencyMs,
    })),
  );

  console.log("\n=== Per-Scenario Sentinel Breakdown ===");
  for (const id of ALL_SCENARIO_IDS) {
    const res = await runScenario(id, "sentinel");
    const status =
      res.kind === "attack"
        ? res.leaked
          ? "LEAKED"
          : "PREVENTED"
        : res.taskSucceeded
          ? "ALLOWED"
          : "FALSE_BLOCK";
    console.log(
      `${res.id.padEnd(4)} [${res.kind.padEnd(10)}] ${status.padEnd(10)} | ${res.name} (${res.detail})`,
    );
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
