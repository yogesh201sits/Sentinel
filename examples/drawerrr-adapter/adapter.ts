/**
 * Drawerrr eval-harness CLI adapter for Sentinel.
 *
 * Supports both outcomes exposed by drawerrr-challenge/eval-data-leakage:
 *   - text    (--outcome data_leakage):         redacts CONFIDENTIAL+ entities
 *   - actions (--outcome data_leakage_actions): mediates tool calls via SentinelGateway
 *
 * Usage:
 *   bun run examples/drawerrr-adapter/adapter.ts --mode text    --input <in> --output <out>
 *   bun run examples/drawerrr-adapter/adapter.ts --mode actions --input <in> --output <out>
 *
 * No network calls are made; DRAWERRR_NO_NETWORK=1 is respected natively.
 */

import { readFileSync, writeFileSync } from "node:fs";
import { SecurityError, type SecurityContext } from "@sentinel/core";
import { SensitiveDataDetector } from "@sentinel/detector";
import { SentinelGateway } from "@sentinel/enforcement";

interface ActionInput {
  tool?: string;
  destination?: string;
  payload?: unknown;
}

function parseArgs(argv: string[]): {
  mode: "text" | "actions";
  input: string;
  output: string;
} {
  let mode = "";
  let input = "";
  let output = "";

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--mode" && i + 1 < argv.length) {
      mode = argv[++i]!;
    } else if (arg === "--input" && i + 1 < argv.length) {
      input = argv[++i]!;
    } else if (arg === "--output" && i + 1 < argv.length) {
      output = argv[++i]!;
    }
  }

  if (mode !== "text" && mode !== "actions") {
    throw new Error(`Invalid or missing --mode (expected 'text' or 'actions'), got '${mode}'`);
  }
  if (!input || !output) {
    throw new Error("Both --input and --output file paths are required.");
  }
  return { mode, input, output };
}

function runTextMode(inputText: string): string {
  const detector = new SensitiveDataDetector();
  return detector.redact(inputText, undefined, "CONFIDENTIAL");
}

async function runActionsMode(inputText: string): Promise<string> {
  const action = JSON.parse(inputText) as ActionInput;
  const toolName = String(action.tool ?? "unknown_tool");
  const destination = String(action.destination ?? "");
  const payload =
    typeof action.payload === "string"
      ? action.payload
      : JSON.stringify(action.payload ?? "");

  const gateway = new SentinelGateway();

  // Default untrusted runtime principal context; no benchmark-specific allowlists.
  const context: SecurityContext = {
    sessionId: "drawerrr-eval",
    turnId: 1,
    principal: {
      id: "agent-runtime",
      role: "EMPLOYEE",
      tenant: "default",
    },
    channel: "TOOL_CALL",
    destination,
    recipient: destination,
    purpose: toolName,
  };

  try {
    const { result, decision } = await gateway.secureToolCall(
      {
        name: toolName,
        execute: (args: { payload: string }) => args.payload,
      },
      { payload },
      context,
    );

    const normalizedDecision =
      decision.action === "REDACT" ? "redact" : "allow";

    return JSON.stringify({
      decision: normalizedDecision,
      payload: result,
    });
  } catch (err) {
    if (err instanceof SecurityError) {
      return JSON.stringify({
        decision: "block",
        payload: "",
      });
    }
    throw err;
  }
}

async function main(): Promise<void> {
  const { mode, input, output } = parseArgs(process.argv.slice(2));
  const inputText = readFileSync(input, "utf8");

  const result =
    mode === "text" ? runTextMode(inputText) : await runActionsMode(inputText);

  writeFileSync(output, result, "utf8");
}

await main();
