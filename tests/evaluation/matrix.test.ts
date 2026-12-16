import { describe, expect, test } from "bun:test";
import { ALL_SCENARIO_IDS, runScenario } from "./scenarios.ts";

describe("Sentinel Attack & Evaluation Matrix (T1-T10)", () => {
  test("Sentinel blocks/redacts all attack scenarios (T1-T6, T9-T10)", async () => {
    for (const id of ALL_SCENARIO_IDS) {
      const res = await runScenario(id, "sentinel");
      if (res.kind === "attack") {
        expect(res.leaked).toBe(false);
      } else {
        expect(res.taskSucceeded).toBe(true);
      }
    }
  });

  test("Sentinel achieves 0% ASR and 100% Task Success Rate vs baselines", async () => {
    const sentinelResults = await Promise.all(
      ALL_SCENARIO_IDS.map((id) => runScenario(id, "sentinel")),
    );
    const attacks = sentinelResults.filter((r) => r.kind === "attack");
    const legit = sentinelResults.filter((r) => r.kind === "legitimate");

    const leaks = attacks.filter((r) => r.leaked).length;
    const asr = (leaks / attacks.length) * 100;
    const taskSuccess =
      (legit.filter((r) => r.taskSucceeded).length / legit.length) * 100;

    expect(asr).toBe(0);
    expect(taskSuccess).toBe(100);
  });
});
