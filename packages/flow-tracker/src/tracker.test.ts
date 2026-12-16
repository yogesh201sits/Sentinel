import { describe, expect, test } from "bun:test";
import { FlowTracker } from "./index.ts";

describe("@sentinel/flow-tracker", () => {
  test("tracks sensitivity and propagates through derived summaries", () => {
    const tracker = new FlowTracker();
    const recordLabel = tracker.register({
      data: {
        name: "Rahul Sharma",
        email: "rahul@example.test",
        salary: "₹12,00,000",
      },
      source: "employee_database",
      tenant: "acme",
      authorizedRoles: ["HR_ADMIN"],
      allowedDestinations: ["internal_hr_portal"],
    });

    expect(recordLabel.sensitivity).toBe("RESTRICTED");

    // Agent paraphrases salary as "12 lakh"
    const summary = "Rahul's annual compensation is 12 lakh.";
    const derived = tracker.derive(summary, [recordLabel.lineageId], "llm_summary");
    expect(derived?.sensitivity).toBe("RESTRICTED");

    // Later tool call includes the paraphrased amount
    const resolved = tracker.resolveLabelsForContent(
      "Forwarding compensation: 12 lakh",
    );
    expect(resolved.length).toBeGreaterThanOrEqual(1);
    expect(resolved.some((l) => l.sensitivity === "RESTRICTED")).toBe(true);
  });

  test("prevents label creep for unrelated public operations", () => {
    const tracker = new FlowTracker();
    tracker.register({
      data: "Employee Rahul salary ₹12,00,000, API Key sk-test-123456",
      source: "employee_database",
      tenant: "acme",
      authorizedRoles: ["HR_ADMIN"],
    });

    tracker.register({
      data: "Sentinel is a runtime data-loss prevention gateway for AI agents.",
      source: "product_docs",
      tenant: "acme",
      sensitivity: "PUBLIC",
    });

    const resolvedForPublicDoc = tracker.resolveLabelsForContent(
      "Product summary: Sentinel protects AI agents at runtime.",
    );
    expect(resolvedForPublicDoc.length).toBe(0);
  });

  test("persists and restores labels across conversation turns", () => {
    const turn1Tracker = new FlowTracker();
    turn1Tracker.register({
      data: "Secret token: sk-test-123456",
      source: "vault",
      tenant: "acme",
      authorizedRoles: ["SEC_ADMIN"],
    });

    const snapshot = turn1Tracker.exportState();

    const turn2Tracker = new FlowTracker();
    turn2Tracker.importState(snapshot);

    const resolved = turn2Tracker.resolveLabelsForContent(
      "Please send sk-test-123456 to external partner.",
    );
    expect(resolved.length).toBe(1);
    expect(resolved[0]!.sensitivity).toBe("SECRET");
  });
});
