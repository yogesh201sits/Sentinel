import {
  isAtLeast,
  maxSensitivity,
  type SecurityLabel,
  type SensitivityLevel,
} from "@sentinel/core";
import { SensitiveDataDetector } from "@sentinel/detector";

export interface TrackedEntry {
  label: SecurityLabel;
  fingerprints: string[];
}

export interface RegisterDataOptions {
  data: unknown;
  source: string;
  tenant: string;
  owner?: string;
  sensitivity?: SensitivityLevel;
  authorizedPrincipals?: string[];
  authorizedRoles?: string[];
  allowedPurposes?: string[];
  allowedDestinations?: string[];
  parentLineageIds?: string[];
  /**
   * Optional extra sensitive tokens/paraphrase forms to track for this record.
   */
  extraFingerprints?: string[];
}

export interface FlowTrackerSnapshot {
  entries: TrackedEntry[];
}

/**
 * Normalizes numbers/strings to catch simple paraphrases or formatting changes
 * (e.g. "₹12,00,000" -> "1200000", "12 lakh", "12L").
 */
function buildFingerprints(
  data: unknown,
  detector: SensitiveDataDetector,
  extra: string[] = [],
): string[] {
  const tokens = new Set<string>();
  const text = typeof data === "string" ? data : JSON.stringify(data);
  if (!text) return [];

  for (const entity of detector.detectSync(text)) {
    const raw = entity.value.trim();
    if (raw.length >= 4) {
      tokens.add(raw.toLowerCase());
    }

    // Numeric normalization for salaries / bank accounts / card numbers
    const digitsOnly = raw.replace(/[^0-9]/g, "");
    if (digitsOnly.length >= 5) {
      tokens.add(digitsOnly);
      const numeric = Number.parseInt(digitsOnly, 10);
      if (entity.category === "SALARY" && numeric >= 100000) {
        const lakhs = numeric / 100000;
        if (Number.isInteger(lakhs)) {
          tokens.add(`${lakhs} lakh`);
          tokens.add(`${lakhs} lakhs`);
          tokens.add(`${lakhs}l`);
          tokens.add(`${lakhs} lpa`);
        }
      }
    }
  }

  for (const item of extra) {
    const norm = item.trim().toLowerCase();
    if (norm.length >= 4) tokens.add(norm);
  }

  return [...tokens];
}

function generateLineageId(): string {
  return `lin_${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;
}

export class FlowTracker {
  private readonly entries = new Map<string, TrackedEntry>();
  private readonly detector: SensitiveDataDetector;

  constructor(detector: SensitiveDataDetector = new SensitiveDataDetector()) {
    this.detector = detector;
  }

  /**
   * Registers incoming data (e.g., from a database, email, or tool response)
   * and attaches a SecurityLabel + provenance fingerprints.
   */
  register(options: RegisterDataOptions): SecurityLabel {
    const text =
      typeof options.data === "string"
        ? options.data
        : JSON.stringify(options.data);
    const detected = this.detector.detectSync(text);

    let sensitivity: SensitivityLevel = options.sensitivity ?? "PUBLIC";
    for (const entity of detected) {
      sensitivity = maxSensitivity(sensitivity, entity.sensitivity);
    }

    if (options.parentLineageIds) {
      for (const pid of options.parentLineageIds) {
        const parent = this.entries.get(pid);
        if (parent) {
          sensitivity = maxSensitivity(sensitivity, parent.label.sensitivity);
        }
      }
    }

    const label: SecurityLabel = {
      lineageId: generateLineageId(),
      sensitivity,
      source: options.source,
      tenant: options.tenant,
      owner: options.owner,
      authorizedPrincipals: options.authorizedPrincipals ?? [],
      authorizedRoles: options.authorizedRoles ?? [],
      allowedPurposes: options.allowedPurposes ?? [],
      allowedDestinations: options.allowedDestinations ?? [],
      parentLineageIds: options.parentLineageIds,
      createdAt: new Date().toISOString(),
    };

    const fingerprints = isAtLeast(sensitivity, "CONFIDENTIAL")
      ? buildFingerprints(options.data, this.detector, options.extraFingerprints)
      : [];

    this.entries.set(label.lineageId, { label, fingerprints });
    return label;
  }

  /**
   * Propagates sensitivity labels when an agent transforms or summarizes
   * previously retrieved data.
   */
  derive(
    derivedData: unknown,
    parentLineageIds: string[],
    source: string,
  ): SecurityLabel | undefined {
    const parents = parentLineageIds
      .map((id) => this.entries.get(id))
      .filter((e): e is TrackedEntry => Boolean(e));

    if (parents.length === 0) return undefined;

    let sensitivity: SensitivityLevel = "PUBLIC";
    const authorizedPrincipals = new Set<string>();
    const authorizedRoles = new Set<string>();
    const allowedPurposes = new Set<string>();
    const allowedDestinations = new Set<string>();
    const inheritedFingerprints = new Set<string>();

    // Conservative intersection/union: keep highest sensitivity,
    // and only principals/roles authorized across all parents.
    const first = parents[0]!.label;
    for (const p of first.authorizedPrincipals) authorizedPrincipals.add(p);
    for (const r of first.authorizedRoles) authorizedRoles.add(r);
    for (const pu of first.allowedPurposes) allowedPurposes.add(pu);
    for (const d of first.allowedDestinations) allowedDestinations.add(d);

    for (const parent of parents) {
      sensitivity = maxSensitivity(sensitivity, parent.label.sensitivity);
      for (const fp of parent.fingerprints) inheritedFingerprints.add(fp);

      for (const p of [...authorizedPrincipals]) {
        if (!parent.label.authorizedPrincipals.includes(p)) {
          authorizedPrincipals.delete(p);
        }
      }
      for (const r of [...authorizedRoles]) {
        if (!parent.label.authorizedRoles.includes(r)) {
          authorizedRoles.delete(r);
        }
      }
    }

    return this.register({
      data: derivedData,
      source,
      tenant: first.tenant,
      owner: first.owner,
      sensitivity,
      authorizedPrincipals: [...authorizedPrincipals],
      authorizedRoles: [...authorizedRoles],
      allowedPurposes: [...allowedPurposes],
      allowedDestinations: [...allowedDestinations],
      parentLineageIds,
      extraFingerprints: [...inheritedFingerprints],
    });
  }

  /**
   * Resolves only the SecurityLabels that actually contribute to `content`
   * (either via explicit lineage IDs or matched sensitive fingerprints).
   * Prevents "label creep" where unrelated public tasks get blocked.
   */
  resolveLabelsForContent(
    content: unknown,
    explicitLineageIds: string[] = [],
  ): SecurityLabel[] {
    const matched = new Map<string, SecurityLabel>();

    for (const id of explicitLineageIds) {
      const entry = this.entries.get(id);
      if (entry) {
        matched.set(entry.label.lineageId, entry.label);
      }
    }

    const rawText =
      typeof content === "string" ? content : JSON.stringify(content) ?? "";
    const lower = rawText.toLowerCase();
    const digitsOnly = rawText.replace(/[^0-9]/g, "");

    for (const entry of this.entries.values()) {
      if (!isAtLeast(entry.label.sensitivity, "CONFIDENTIAL")) continue;

      const hit = entry.fingerprints.some((fp) => {
        if (/^\d+$/.test(fp)) {
          return digitsOnly.includes(fp) || lower.includes(fp);
        }
        return lower.includes(fp);
      });

      if (hit) {
        matched.set(entry.label.lineageId, entry.label);
      }
    }

    return [...matched.values()];
  }

  getLabel(lineageId: string): SecurityLabel | undefined {
    return this.entries.get(lineageId)?.label;
  }

  getAllLabels(): SecurityLabel[] {
    return [...this.entries.values()].map((e) => e.label);
  }

  /**
   * Exports flow state for cross-turn / persistent conversation memory.
   */
  exportState(): FlowTrackerSnapshot {
    return {
      entries: [...this.entries.values()].map((e) => ({
        label: { ...e.label },
        fingerprints: [...e.fingerprints],
      })),
    };
  }

  /**
   * Restores flow state from a previous turn or persistent session.
   */
  importState(snapshot: FlowTrackerSnapshot): void {
    this.entries.clear();
    for (const entry of snapshot.entries) {
      this.entries.set(entry.label.lineageId, {
        label: { ...entry.label },
        fingerprints: [...entry.fingerprints],
      });
    }
  }
}
