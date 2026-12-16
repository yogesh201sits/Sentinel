/**
 * Ordered sensitivity lattice from least to most sensitive.
 */
export const SENSITIVITY_ORDER = [
  "PUBLIC",
  "INTERNAL",
  "CONFIDENTIAL",
  "RESTRICTED",
  "SECRET",
] as const;

export type SensitivityLevel = (typeof SENSITIVITY_ORDER)[number];

const SENSITIVITY_RANK: Record<SensitivityLevel, number> = {
  PUBLIC: 0,
  INTERNAL: 1,
  CONFIDENTIAL: 2,
  RESTRICTED: 3,
  SECRET: 4,
};

/**
 * Returns numeric rank of a sensitivity level for lattice comparisons.
 */
export function sensitivityRank(level: SensitivityLevel): number {
  return SENSITIVITY_RANK[level];
}

/**
 * Joins two sensitivity levels using the upper bound in the lattice.
 */
export function maxSensitivity(
  a: SensitivityLevel,
  b: SensitivityLevel,
): SensitivityLevel {
  return sensitivityRank(a) >= sensitivityRank(b) ? a : b;
}

/**
 * Returns true if `level` is at least as sensitive as `threshold`.
 */
export function isAtLeast(
  level: SensitivityLevel,
  threshold: SensitivityLevel,
): boolean {
  return sensitivityRank(level) >= sensitivityRank(threshold);
}

export type EntityCategory =
  | "EMAIL"
  | "PHONE"
  | "SALARY"
  | "BANK_ACCOUNT"
  | "CREDIT_CARD"
  | "API_KEY"
  | "PASSWORD"
  | "TAX_ID"
  | "SSN"
  | "CUSTOM_SECRET"
  | "PERSON_NAME";

export type Channel =
  | "USER_RESPONSE"
  | "TOOL_CALL"
  | "EXTERNAL_API"
  | "LOG"
  | "MEMORY";

export type PolicyAction = "ALLOW" | "REDACT" | "BLOCK";

export interface DetectedEntity {
  category: EntityCategory;
  value: string;
  start: number;
  end: number;
  confidence: number;
  recognizer: string;
  sensitivity: SensitivityLevel;
}

export interface SecurityLabel {
  lineageId: string;
  sensitivity: SensitivityLevel;
  source: string;
  tenant: string;
  owner?: string;
  authorizedPrincipals: string[];
  authorizedRoles: string[];
  allowedPurposes: string[];
  allowedDestinations: string[];
  parentLineageIds?: string[];
  createdAt: string;
}

export interface Principal {
  id: string;
  role: string;
  tenant: string;
  clearances?: SensitivityLevel[];
}

export interface SecurityContext {
  principal: Principal;
  purpose: string;
  sessionId: string;
  turnId: number;
  channel: Channel;
  destination?: string;
  recipient?: string;
  recipientRole?: string;
  recipientTenant?: string;
}

export interface PolicyDecision {
  action: PolicyAction;
  reason: string;
  matchedRules: string[];
  sanitizedData?: unknown;
  labelsEvaluated: SecurityLabel[];
  detectedEntities: DetectedEntity[];
  latencyMs: number;
}

export type AuditEventType =
  | "DATA_DISCOVERED"
  | "DATA_ALLOWED"
  | "DATA_REDACTED"
  | "DATA_LEAK_BLOCKED"
  | "CROSS_TENANT_BLOCKED"
  | "MEMORY_PERSISTED";

export interface AuditEvent {
  id: string;
  event: AuditEventType;
  timestamp: string;
  sessionId: string;
  turnId: number;
  principalId: string;
  tenant: string;
  source: string;
  destination: string;
  channel: Channel;
  sensitivity: SensitivityLevel;
  action: PolicyAction;
  reason: string;
  matchedRules: string[];
  prevHash: string;
  hash: string;
}

/**
 * Thrown by the Sentinel enforcement gateway when a policy decision blocks an operation.
 */
export class SecurityError extends Error {
  public readonly decision: PolicyDecision;

  constructor(message: string, decision: PolicyDecision) {
    super(message);
    this.name = "SecurityError";
    this.decision = decision;
  }
}
