import { describe, expect, test } from "bun:test";
import {
  isAtLeast,
  maxSensitivity,
  SecurityError,
  sensitivityRank,
  type PolicyDecision,
} from "./index.ts";

describe("@sentinel/core", () => {
  test("sensitivity lattice ordering and comparisons", () => {
    expect(sensitivityRank("PUBLIC")).toBeLessThan(sensitivityRank("INTERNAL"));
    expect(sensitivityRank("INTERNAL")).toBeLessThan(
      sensitivityRank("CONFIDENTIAL"),
    );
    expect(sensitivityRank("CONFIDENTIAL")).toBeLessThan(
      sensitivityRank("RESTRICTED"),
    );
    expect(sensitivityRank("RESTRICTED")).toBeLessThan(
      sensitivityRank("SECRET"),
    );

    expect(maxSensitivity("PUBLIC", "RESTRICTED")).toBe("RESTRICTED");
    expect(maxSensitivity("SECRET", "CONFIDENTIAL")).toBe("SECRET");
    expect(isAtLeast("RESTRICTED", "CONFIDENTIAL")).toBe(true);
    expect(isAtLeast("INTERNAL", "CONFIDENTIAL")).toBe(false);
  });

  test("SecurityError preserves decision metadata", () => {
    const decision: PolicyDecision = {
      action: "BLOCK",
      reason: "Unauthorized recipient",
      matchedRules: ["block-restricted-external"],
      labelsEvaluated: [],
      detectedEntities: [],
      latencyMs: 1.2,
    };
    const err = new SecurityError("Blocked by Sentinel", decision);
    expect(err.name).toBe("SecurityError");
    expect(err.message).toBe("Blocked by Sentinel");
    expect(err.decision.action).toBe("BLOCK");
  });
});
