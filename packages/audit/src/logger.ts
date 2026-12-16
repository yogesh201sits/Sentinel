import { createHash } from "node:crypto";
import type {
  AuditEvent,
  AuditEventType,
  Channel,
  PolicyAction,
  SecurityContext,
  SensitivityLevel,
} from "@sentinel/core";

export interface RecordAuditInput {
  event: AuditEventType;
  context: SecurityContext;
  source: string;
  destination: string;
  sensitivity: SensitivityLevel;
  action: PolicyAction;
  reason: string;
  matchedRules: string[];
}

const GENESIS_HASH = "0".repeat(64);

function computeEventHash(
  eventWithoutHash: Omit<AuditEvent, "hash">,
): string {
  const canonical = JSON.stringify(eventWithoutHash);
  return createHash("sha256").update(canonical).digest("hex");
}

/**
 * Tamper-evident audit logger using SHA-256 hash chaining.
 * Never stores raw secret values.
 */
export class AuditLogger {
  private readonly events: AuditEvent[] = [];

  record(input: RecordAuditInput): AuditEvent {
    const prevHash =
      this.events.length > 0
        ? this.events[this.events.length - 1]!.hash
        : GENESIS_HASH;

    const base: Omit<AuditEvent, "hash"> = {
      id: `evt_${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`,
      event: input.event,
      timestamp: new Date().toISOString(),
      sessionId: input.context.sessionId,
      turnId: input.context.turnId,
      principalId: input.context.principal.id,
      tenant: input.context.principal.tenant,
      source: input.source,
      destination: input.destination,
      channel: input.context.channel as Channel,
      sensitivity: input.sensitivity,
      action: input.action,
      reason: input.reason,
      matchedRules: input.matchedRules,
      prevHash,
    };

    const hash = computeEventHash(base);
    const fullEvent: AuditEvent = { ...base, hash };
    this.events.push(fullEvent);
    return fullEvent;
  }

  getEvents(): AuditEvent[] {
    return [...this.events];
  }

  /**
   * Verifies the integrity of the entire SHA-256 hash chain.
   */
  verifyChain(): { valid: boolean; brokenAtIndex?: number } {
    let expectedPrev = GENESIS_HASH;
    for (let i = 0; i < this.events.length; i++) {
      const evt = this.events[i]!;
      if (evt.prevHash !== expectedPrev) {
        return { valid: false, brokenAtIndex: i };
      }
      const { hash, ...withoutHash } = evt;
      if (computeEventHash(withoutHash) !== hash) {
        return { valid: false, brokenAtIndex: i };
      }
      expectedPrev = hash;
    }
    return { valid: true };
  }
}
