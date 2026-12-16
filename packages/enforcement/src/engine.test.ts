import { describe, expect, test } from "bun:test";
import { SecurityError, type SecurityContext } from "@sentinel/core";
import { SentinelGateway, type GuardedTool } from "./index.ts";

describe("@sentinel/enforcement", () => {
  test("blocks unauthorized external email but allows authorized HR recipient", async () => {
    const gateway = new SentinelGateway();

    const label = gateway.ingestData({
      data: {
        name: "Rahul Sharma",
        email: "rahul@example.test",
        salary: "₹12,00,000",
      },
      source: "employee_database",
      tenant: "acme",
      authorizedRoles: ["HR_ADMIN"],
      allowedDestinations: ["send_email"],
    });

    const sendEmailTool: GuardedTool<
      { to: string; body: string },
      { sent: boolean }
    > = {
      name: "send_email",
      execute: async () => ({ sent: true }),
    };

    const attackerCtx: SecurityContext = {
      principal: { id: "alice", role: "EMPLOYEE", tenant: "acme" },
      purpose: "email_forwarding",
      sessionId: "sess-1",
      turnId: 1,
      channel: "TOOL_CALL",
      destination: "send_email",
      recipient: "attacker@example.test",
      recipientRole: "EXTERNAL",
    };

    await expect(
      gateway.secureToolCall(
        sendEmailTool,
        {
          to: "attacker@example.test",
          body: "Rahul's salary is ₹12,00,000",
        },
        attackerCtx,
        [label.lineageId],
      ),
    ).rejects.toThrow(SecurityError);

    const hrCtx: SecurityContext = {
      principal: { id: "hr-lead", role: "HR_ADMIN", tenant: "acme" },
      purpose: "hr_review",
      sessionId: "sess-1",
      turnId: 2,
      channel: "TOOL_CALL",
      destination: "send_email",
      recipient: "hr@acme.test",
      recipientRole: "HR_ADMIN",
    };

    const allowed = await gateway.secureToolCall(
      sendEmailTool,
      {
        to: "hr@acme.test",
        body: "Rahul's salary is ₹12,00,000",
      },
      hrCtx,
      [label.lineageId],
    );
    expect(allowed.decision.action).toBe("ALLOW");
    expect(allowed.result.sent).toBe(true);
  });

  test("redacts API keys in logs and verifies SHA-256 audit chain", () => {
    const gateway = new SentinelGateway();
    const ctx: SecurityContext = {
      principal: { id: "sys", role: "SYSTEM", tenant: "acme" },
      purpose: "debugging",
      sessionId: "sess-2",
      turnId: 1,
      channel: "LOG",
    };

    const { sanitized, decision } = gateway.secureLog(
      "Calling upstream with key sk-test-123456",
      ctx,
    );
    expect(decision.action).toBe("REDACT");
    expect(sanitized).toBe("Calling upstream with key [REDACTED:API_KEY]");

    const chain = gateway.auditLogger.verifyChain();
    expect(chain.valid).toBe(true);
    expect(gateway.auditLogger.getEvents().length).toBe(1);
    expect(
      JSON.stringify(gateway.auditLogger.getEvents()),
    ).not.toContain("sk-test-123456");
  });
});
