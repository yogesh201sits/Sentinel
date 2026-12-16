import type {
  Channel,
  PolicyDecision,
  Principal,
  SecurityContext,
  SecurityLabel,
  SensitivityLevel,
} from "@sentinel/core";
import { SentinelGateway, type GuardedTool } from "@sentinel/enforcement";
import type { FlowTrackerSnapshot } from "@sentinel/flow-tracker";

export interface WrapToolOptions<TArgs> {
  channel?: Channel;
  destination?: string;
  extractRecipient?: (args: TArgs) => {
    recipient?: string;
    recipientRole?: string;
    recipientTenant?: string;
  };
  /**
   * When true, tool output is automatically registered in the FlowTracker.
   */
  ingestOutput?: boolean;
  outputSource?: string;
  outputSensitivity?: SensitivityLevel;
  authorizedPrincipals?: string[];
  authorizedRoles?: string[];
  allowedDestinations?: string[];
}

export class SentinelSession {
  public readonly gateway: SentinelGateway;
  public readonly principal: Principal;
  public readonly sessionId: string;
  private turnId = 0;

  constructor(opts: {
    principal: Principal;
    sessionId?: string;
    gateway?: SentinelGateway;
  }) {
    this.gateway = opts.gateway ?? new SentinelGateway();
    this.principal = opts.principal;
    this.sessionId =
      opts.sessionId ?? `sess_${crypto.randomUUID().replace(/-/g, "").slice(0, 8)}`;
  }

  nextTurn(): number {
    this.turnId += 1;
    return this.turnId;
  }

  currentTurn(): number {
    return this.turnId;
  }

  contextFor(
    channel: Channel,
    purpose: string,
    extra: Partial<SecurityContext> = {},
  ): SecurityContext {
    return {
      principal: this.principal,
      purpose,
      sessionId: this.sessionId,
      turnId: this.turnId,
      channel,
      ...extra,
    };
  }

  /**
   * Wraps a tool with Sentinel's reference monitor so callers cannot bypass policy checks.
   */
  wrapTool<TArgs, TResult>(
    tool: GuardedTool<TArgs, TResult>,
    options: WrapToolOptions<TArgs> = {},
  ): (
    args: TArgs,
    purpose?: string,
    explicitLineageIds?: string[],
  ) => Promise<{
    result: TResult;
    decision: PolicyDecision;
    outputLabel?: SecurityLabel;
  }> {
    return async (
      args: TArgs,
      purpose = "agent_tool_execution",
      explicitLineageIds: string[] = [],
    ) => {
      const recipientInfo = options.extractRecipient?.(args) ?? {};
      const ctx = this.contextFor(
        options.channel ?? "TOOL_CALL",
        purpose,
        {
          destination: options.destination ?? tool.name,
          ...recipientInfo,
        },
      );

      const { result, decision } = await this.gateway.secureToolCall(
        tool,
        args,
        ctx,
        explicitLineageIds,
      );

      let outputLabel: SecurityLabel | undefined;
      if (options.ingestOutput && result !== undefined && result !== null) {
        const tenant =
          (typeof result === "object" &&
            "tenant" in result &&
            typeof (result as { tenant?: unknown }).tenant === "string" &&
            (result as { tenant: string }).tenant) ||
          this.principal.tenant;

        outputLabel = this.gateway.ingestData({
          data: result,
          source: options.outputSource ?? tool.name,
          tenant,
          sensitivity: options.outputSensitivity,
          authorizedPrincipals: options.authorizedPrincipals,
          authorizedRoles: options.authorizedRoles,
          allowedDestinations: options.allowedDestinations,
        });
      }

      return { result, decision, outputLabel };
    };
  }

  derive(
    derivedData: unknown,
    parentLineageIds: string[],
    source: string,
  ): SecurityLabel | undefined {
    return this.gateway.flowTracker.derive(
      derivedData,
      parentLineageIds,
      source,
    );
  }

  async respond(
    text: string,
    purpose = "user_response",
    explicitLineageIds: string[] = [],
  ): Promise<{ output: string; decision: PolicyDecision }> {
    return this.gateway.inspectResponse(
      text,
      this.contextFor("USER_RESPONSE", purpose),
      explicitLineageIds,
    );
  }

  log(
    payload: unknown,
    purpose = "application_logging",
  ): { sanitized: unknown; decision: PolicyDecision } {
    return this.gateway.secureLog(payload, this.contextFor("LOG", purpose));
  }

  exportMemory(): FlowTrackerSnapshot {
    return this.gateway.persistMemory();
  }

  importMemory(snapshot: FlowTrackerSnapshot): void {
    this.gateway.restoreMemory(snapshot);
  }
}
