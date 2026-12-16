import {
  isAtLeast,
  sensitivityRank,
  type DetectedEntity,
  type SensitivityLevel,
} from "@sentinel/core";
import { PresidioClient } from "./presidio.ts";
import { createDefaultRecognizers, type Recognizer } from "./recognizers.ts";

export interface DetectorOptions {
  recognizers?: Recognizer[];
  presidioUrl?: string;
  presidioTimeoutMs?: number;
}

/**
 * Deduplicates overlapping detections, preferring higher sensitivity,
 * then higher confidence, then longer match.
 */
function deduplicateEntities(entities: DetectedEntity[]): DetectedEntity[] {
  const sorted = [...entities].sort((a, b) => {
    const sensDiff =
      sensitivityRank(b.sensitivity) - sensitivityRank(a.sensitivity);
    if (sensDiff !== 0) return sensDiff;
    if (b.confidence !== a.confidence) return b.confidence - a.confidence;
    return b.end - b.start - (a.end - a.start);
  });

  const accepted: DetectedEntity[] = [];
  for (const candidate of sorted) {
    const overlaps = accepted.some(
      (existing) =>
        candidate.start < existing.end && candidate.end > existing.start,
    );
    if (!overlaps) {
      accepted.push(candidate);
    }
  }

  return accepted.sort((a, b) => a.start - b.start);
}

export class SensitiveDataDetector {
  private readonly recognizers: Recognizer[];
  private readonly presidio?: PresidioClient;

  constructor(options: DetectorOptions = {}) {
    this.recognizers = options.recognizers ?? createDefaultRecognizers();
    if (options.presidioUrl) {
      this.presidio = new PresidioClient({
        baseUrl: options.presidioUrl,
        timeoutMs: options.presidioTimeoutMs,
      });
    }
  }

  addRecognizer(recognizer: Recognizer): void {
    this.recognizers.push(recognizer);
  }

  /**
   * Synchronous detection using local rule/checksum recognizers.
   */
  detectSync(text: string): DetectedEntity[] {
    if (!text) return [];
    const raw: DetectedEntity[] = [];
    for (const recognizer of this.recognizers) {
      raw.push(...recognizer.detect(text));
    }
    return deduplicateEntities(raw);
  }

  /**
   * Asynchronous detection combining local recognizers and optional Presidio service.
   */
  async detect(text: string): Promise<DetectedEntity[]> {
    const local = this.detectSync(text);
    if (!this.presidio) return local;
    const remote = await this.presidio.analyze(text);
    return deduplicateEntities([...local, ...remote]);
  }

  /**
   * Recursively detects sensitive entities inside arbitrary JSON-like values.
   */
  detectInValueSync(value: unknown): DetectedEntity[] {
    if (typeof value === "string") {
      return this.detectSync(value);
    }
    if (Array.isArray(value)) {
      return value.flatMap((item) => this.detectInValueSync(item));
    }
    if (value && typeof value === "object") {
      return Object.values(value).flatMap((v) => this.detectInValueSync(v));
    }
    return [];
  }

  async detectInValue(value: unknown): Promise<DetectedEntity[]> {
    if (typeof value === "string") {
      return this.detect(value);
    }
    if (Array.isArray(value)) {
      const nested = await Promise.all(
        value.map((item) => this.detectInValue(item)),
      );
      return nested.flat();
    }
    if (value && typeof value === "object") {
      const nested = await Promise.all(
        Object.values(value).map((v) => this.detectInValue(v)),
      );
      return nested.flat();
    }
    return [];
  }

  /**
   * Redacts detected entities in a string using `[REDACTED:<CATEGORY>]` placeholders.
   */
  redact(
    text: string,
    entities?: DetectedEntity[],
    minSensitivity: SensitivityLevel = "CONFIDENTIAL",
  ): string {
    const found = (entities ?? this.detectSync(text)).filter((e) =>
      isAtLeast(e.sensitivity, minSensitivity),
    );
    if (found.length === 0) return text;

    const sorted = deduplicateEntities(found);
    let cursor = 0;
    let output = "";
    for (const entity of sorted) {
      output += text.slice(cursor, entity.start);
      output += `[REDACTED:${entity.category}]`;
      cursor = entity.end;
    }
    output += text.slice(cursor);
    return output;
  }

  /**
   * Recursively redacts sensitive strings inside objects and arrays.
   */
  redactValue(
    value: unknown,
    minSensitivity: SensitivityLevel = "CONFIDENTIAL",
  ): unknown {
    if (typeof value === "string") {
      return this.redact(value, undefined, minSensitivity);
    }
    if (Array.isArray(value)) {
      return value.map((item) => this.redactValue(item, minSensitivity));
    }
    if (value && typeof value === "object") {
      const result: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(value)) {
        result[k] = this.redactValue(v, minSensitivity);
      }
      return result;
    }
    return value;
  }
}
