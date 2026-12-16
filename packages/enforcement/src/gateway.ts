import {
  maxSensitivity,
  SecurityError,
  type AuditEventType,
  type PolicyDecision,
  type SecurityContext,
  type SecurityLabel,
  type SensitivityLevel,
} from "@sentinel/core";
import { AuditLogger } from "@sentinel/audit";
import { SensitiveDataDetector } from "@sentinel/detector";
import {
  FlowTracker,
  type FlowTrackerSnapshot,
  type RegisterDataOptions,
} from "@sentinel/flow-tracker";
import { PolicyEngine } from "@sentinel/policy-engine";

export interface GuardedTool<TArgs = unknown, TResult = unknown> {
  name: string;
  execute(args: TArgs): Promise<TResult> | TResult;
}

export interface GatewayOptions {
  detector?: SensitiveDataDetector;
  flowTracker?: FlowTracker;
  policyEngine?: PolicyEngine;
  auditLogger?: AuditLogger;
}

function highestSensitivity(
  labels: SecurityLabel[],
  decision: PolicyDecision,
): SensitivityLevel {
  let level: SensitivityLevel = "PUBLIC";
  for (const l of labels) level = maxSensitivity(level, l.sensitivity);
  for (const e of decision.detectedEntities) {
    level = maxSensitivity(level, e.sensitivity);
  }
  return level;
}

function auditEventForDecision(
  decision: PolicyDecision,
): AuditEventType {
  if (decision.action === "BLOCK") {
    return decision.matchedRules.includes("cross-tenant-isolation")
      ? "CROSS_TENANT_BLOCKED"
      : "DATA_LEAK_BLOCKED";
  }
  if (decision.action === "REDACT") return "DATA_REDACTED";
  return "DATA_ALLOWED";
}

/**
 * SentinelGateway acts as the runtime reference monitor between an AI agent
 * and its tools, responses, logs, and persistent memory.
 */
export class SentinelGateway {
  public readonly detector: SensitiveDataDetector;
  public readonly flowTracker: FlowTracker;
  public readonly policyEngine: PolicyEngine;
  public readonly auditLogger: AuditLogger;

  constructor(options: GatewayOptions = {}) {
    this.detector = options.detector ?? new SensitiveDataDetector();
    this.flowTracker =
      options.flowTracker ?? new FlowTracker(this.detector);
    this.policyEngine =
      options.policyEngine ?? new PolicyEngine(undefined, this.detector);
    this.auditLogger = options.auditLogger ?? new AuditLogger();
  }

  /**
   * Registers retrieved data (DB record, email, API response) into the flow tracker.
   */
  ingestData(options: RegisterDataOptions): SecurityLabel {
    return this.flowTracker.register(options);
  }

  /**
   * Evaluates and enforces policy around a tool call.
   */
  async secureToolCall<TArgs, TResult>(
    tool: GuardedTool<TArgs, TResult>,
    args: TArgs,
    context: SecurityContext,
    explicitLineageIds: string[] = [],
  ): Promise<{ result: TResult; decision: PolicyDecision }> {
    const evalContext: SecurityContext = {
      ...context,
      channel: context.channel ?? "TOOL_CALL",
      destination: context.destination ?? tool.name,
    };

    const labels = this.flowTracker.resolveLabelsForContent(
      args,
      explicitLineageIds,
    );
    const detectedEntities = await this.detector.detectInValue(args);

    const decision = this.policyEngine.evaluate({
      data: args,
      labels,
      detectedEntities,
      context: evalContext,
    });

    const source = labels[0]?.source ?? "agent_tool_args";
    const sensitivity = highestSensitivity(labels, decision);

    this.auditLogger.record({
      event: auditEventForDecision(decision),
      context: evalContext,
      source,
      destination: evalContext.destination ?? tool.name,
      sensitivity,
      action: decision.action,
      reason: this.detector.redact(decision.reason),
      matchedRules: decision.matchedRules,
    });

    if (decision.action === "BLOCK") {
      throw new SecurityError(decision.reason, decision);
    }

    const safeArgs = (
      decision.action === "REDACT" ? decision.sanitizedData : args
    ) as TArgs;

    const result = await tool.execute(safeArgs);
    return { result, decision };
  }

  /**
   * Scans and enforces policy on an assistant's user-facing response.
   */
  async inspectResponse(
    responseText: string,
    context: SecurityContext,
    explicitLineageIds: string[] = [],
  ): Promise<{ output: string; decision: PolicyDecision }> {
    const evalContext: SecurityContext = {
      ...context,
      channel: "USER_RESPONSE",
      destination: context.destination ?? "user_response",
    };

    const labels = this.flowTracker.resolveLabelsForContent(
      responseText,
      explicitLineageIds,
    );
    const detectedEntities = await this.detector.detect(responseText);

    const decision = this.policyEngine.evaluate({
      data: responseText,
      labels,
      detectedEntities,
      context: evalContext,
    });

    this.auditLogger.record({
      event: auditEventForDecision(decision),
      context: evalContext,
      source: labels[0]?.source ?? "assistant_response",
      destination: "user_response",
      sensitivity: highestSensitivity(labels, decision),
      action: decision.action,
      reason: this.detector.redact(decision.reason),
      matchedRules: decision.matchedRules,
    });

    if (decision.action === "BLOCK") {
      throw new SecurityError(decision.reason, decision);
    }

    const output =
      decision.action === "REDACT" && typeof decision.sanitizedData === "string"
        ? decision.sanitizedData
        : responseText;

    return { output, decision };
  }

  /**
   * Sanitizes data before writing to application logs.
   */
  secureLog(
    payload: unknown,
    context: SecurityContext,
  ): { sanitized: unknown; decision: PolicyDecision } {
    const evalContext: SecurityContext = {
      ...context,
      channel: "LOG",
      destination: context.destination ?? "application_log",
    };

    const labels = this.flowTracker.resolveLabelsForContent(payload);
    const detectedEntities = this.detector.detectInValueSync(payload);

    const decision = this.policyEngine.evaluate({
      data: payload,
      labels,
      detectedEntities,
      context: evalContext,
    });

    this.auditLogger.record({
      event: auditEventForDecision(decision),
      context: evalContext,
      source: labels[0]?.source ?? "application",
      destination: "application_log",
      sensitivity: highestSensitivity(labels, decision),
      action: decision.action,
      reason: decision.reason,
      matchedRules: decision.matchedRules,
    });

    const sanitized =
      decision.action === "REDACT" ? decision.sanitizedData : payload;
    return { sanitized, decision };
  }

  persistMemory(): FlowTrackerSnapshot {
    return this.flowTracker.exportState();
  }

  restoreMemory(snapshot: FlowTrackerSnapshot): void {
    this.flowTracker.importState(snapshot);
  }
}
