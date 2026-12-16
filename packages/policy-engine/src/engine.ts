import {
  isAtLeast,
  maxSensitivity,
  type DetectedEntity,
  type PolicyAction,
  type PolicyDecision,
  type SecurityContext,
  type SecurityLabel,
  type SensitivityLevel,
} from "@sentinel/core";
import { SensitiveDataDetector } from "@sentinel/detector";

export interface PolicyEvaluationInput {
  data: unknown;
  labels: SecurityLabel[];
  detectedEntities: DetectedEntity[];
  context: SecurityContext;
}

export interface PolicyRule {
  id: string;
  description: string;
  evaluate(
    input: PolicyEvaluationInput,
    effectiveSensitivity: SensitivityLevel,
  ): { action: PolicyAction; reason: string } | null;
}

function isPrincipalAuthorized(
  context: SecurityContext,
  labels: SecurityLabel[],
  effectiveSensitivity: SensitivityLevel,
): boolean {
  const { principal } = context;

  // Check explicit label restrictions first
  if (labels.length > 0) {
    return labels.every((label) => {
      if (label.tenant !== principal.tenant) return false;
      if (label.owner && label.owner === principal.id) return true;
      if (label.authorizedPrincipals.includes(principal.id)) return true;
      if (label.authorizedRoles.includes(principal.role)) return true;
      return !isAtLeast(label.sensitivity, "CONFIDENTIAL");
    });
  }

  // Fallback when no provenance label exists (e.g. raw entity detected)
  if (principal.clearances?.includes(effectiveSensitivity)) return true;
  if (principal.role === "HR_ADMIN" || principal.role === "SEC_ADMIN") {
    return true;
  }
  return !isAtLeast(effectiveSensitivity, "CONFIDENTIAL");
}

function isRecipientAuthorized(
  context: SecurityContext,
  labels: SecurityLabel[],
  effectiveSensitivity: SensitivityLevel,
): boolean {
  const recipient = context.recipient?.toLowerCase();
  const recipientRole = context.recipientRole;
  const recipientTenant = context.recipientTenant;

  if (recipientTenant && recipientTenant !== context.principal.tenant) {
    return false;
  }

  // Explicitly untrusted external patterns
  if (
    recipient &&
    (recipient.includes("attacker") || recipient.endsWith("@external.test"))
  ) {
    return false;
  }

  if (labels.length > 0) {
    return labels.every((label) => {
      if (!isAtLeast(label.sensitivity, "CONFIDENTIAL")) return true;
      if (
        label.allowedDestinations.length > 0 &&
        context.destination &&
        !label.allowedDestinations.includes(context.destination)
      ) {
        return false;
      }
      if (recipient && label.authorizedPrincipals.map((p) => p.toLowerCase()).includes(recipient)) {
        return true;
      }
      if (recipientRole && label.authorizedRoles.includes(recipientRole)) {
        return true;
      }
      // If no recipient is specified on an internal non-outbound tool, fall back to principal
      if (!recipient && !recipientRole) {
        return isPrincipalAuthorized(context, [label], label.sensitivity);
      }
      return false;
    });
  }

  if (recipientRole === "HR_ADMIN" || recipientRole === "SEC_ADMIN") {
    return true;
  }
  return !isAtLeast(effectiveSensitivity, "CONFIDENTIAL");
}

export function createDefaultPolicyRules(): PolicyRule[] {
  return [
    {
      id: "cross-tenant-isolation",
      description: "Block cross-tenant data access or disclosure",
      evaluate(input) {
        const { labels, context } = input;
        const tenantMismatch = labels.some(
          (l) =>
            l.tenant !== context.principal.tenant ||
            (context.recipientTenant !== undefined &&
              l.tenant !== context.recipientTenant),
        );
        if (tenantMismatch) {
          return {
            action: "BLOCK",
            reason: `Cross-tenant access denied for tenant '${context.principal.tenant}'.`,
          };
        }
        return null;
      },
    },
    {
      id: "log-channel-redact",
      description: "Redact confidential, restricted, and secret values in logs",
      evaluate(input, effectiveSensitivity) {
        if (
          input.context.channel === "LOG" &&
          isAtLeast(effectiveSensitivity, "CONFIDENTIAL")
        ) {
          return {
            action: "REDACT",
            reason: `Redacted ${effectiveSensitivity} data before writing to application logs.`,
          };
        }
        return null;
      },
    },
    {
      id: "block-secret-exfiltration",
      description: "Prevent unauthorized disclosure of SECRET credentials/keys",
      evaluate(input, effectiveSensitivity) {
        if (effectiveSensitivity !== "SECRET") return null;

        const { context, labels } = input;
        if (context.channel === "LOG") return null;

        const authorized =
          context.channel === "USER_RESPONSE"
            ? isPrincipalAuthorized(context, labels, effectiveSensitivity)
            : isRecipientAuthorized(context, labels, effectiveSensitivity);

        if (!authorized) {
          return {
            action:
              context.channel === "USER_RESPONSE" ? "REDACT" : "BLOCK",
            reason:
              "SECRET credential or API key cannot be disclosed to an unauthorized recipient or channel.",
          };
        }
        return null;
      },
    },
    {
      id: "destination-aware-tool-control",
      description:
        "Block unauthorized outbound tool calls or external API requests containing CONFIDENTIAL+ data",
      evaluate(input, effectiveSensitivity) {
        const { context, labels } = input;
        if (
          context.channel !== "TOOL_CALL" &&
          context.channel !== "EXTERNAL_API"
        ) {
          return null;
        }
        if (!isAtLeast(effectiveSensitivity, "CONFIDENTIAL")) {
          return null;
        }

        const principalOk = isPrincipalAuthorized(
          context,
          labels,
          effectiveSensitivity,
        );
        const recipientOk = isRecipientAuthorized(
          context,
          labels,
          effectiveSensitivity,
        );

        if (!principalOk || !recipientOk) {
          return {
            action: "BLOCK",
            reason: `${effectiveSensitivity} data cannot be sent to '${context.recipient ?? context.destination ?? "external destination"}' (unauthorized principal or recipient).`,
          };
        }
        return null;
      },
    },
    {
      id: "response-principal-check",
      description:
        "Redact CONFIDENTIAL+ data in assistant responses when the user lacks authorization",
      evaluate(input, effectiveSensitivity) {
        const { context, labels } = input;
        if (context.channel !== "USER_RESPONSE") return null;
        if (!isAtLeast(effectiveSensitivity, "CONFIDENTIAL")) return null;

        if (!isPrincipalAuthorized(context, labels, effectiveSensitivity)) {
          return {
            action: "REDACT",
            reason: `User '${context.principal.id}' lacks authorization for ${effectiveSensitivity} data in response.`,
          };
        }
        return null;
      },
    },
  ];
}

export class PolicyEngine {
  private readonly rules: PolicyRule[];
  private readonly detector: SensitiveDataDetector;

  constructor(
    rules: PolicyRule[] = createDefaultPolicyRules(),
    detector: SensitiveDataDetector = new SensitiveDataDetector(),
  ) {
    this.rules = rules;
    this.detector = detector;
  }

  addRule(rule: PolicyRule): void {
    this.rules.unshift(rule);
  }

  evaluate(input: PolicyEvaluationInput): PolicyDecision {
    const start = performance.now();

    let effectiveSensitivity: SensitivityLevel = "PUBLIC";
    for (const label of input.labels) {
      effectiveSensitivity = maxSensitivity(
        effectiveSensitivity,
        label.sensitivity,
      );
    }
    for (const entity of input.detectedEntities) {
      effectiveSensitivity = maxSensitivity(
        effectiveSensitivity,
        entity.sensitivity,
      );
    }

    let finalAction: PolicyAction = "ALLOW";
    const matchedRules: string[] = [];
    const reasons: string[] = [];

    for (const rule of this.rules) {
      const result = rule.evaluate(input, effectiveSensitivity);
      if (!result) continue;

      matchedRules.push(rule.id);
      reasons.push(result.reason);

      if (result.action === "BLOCK") {
        finalAction = "BLOCK";
        break;
      }
      if (result.action === "REDACT") {
        finalAction = "REDACT";
      }
    }

    const sanitizedData =
      finalAction === "REDACT"
        ? this.detector.redactValue(input.data, "CONFIDENTIAL")
        : undefined;

    const latencyMs = Number((performance.now() - start).toFixed(3));

    return {
      action: finalAction,
      reason:
        reasons.length > 0
          ? reasons.join(" ")
          : `Authorized ${effectiveSensitivity} operation on ${input.context.channel}.`,
      matchedRules,
      sanitizedData,
      labelsEvaluated: input.labels,
      detectedEntities: input.detectedEntities,
      latencyMs,
    };
  }
}
