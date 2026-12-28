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

const ZERO_WIDTH_RE = /[\u200B-\u200D\uFEFF\u00AD]/;
const CONFUSABLE_MAP: Record<string, string> = {
  // Cyrillic lookalikes
  "\u0430": "a", "\u0435": "e", "\u043E": "o", "\u0440": "p", "\u0441": "c",
  "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u0455": "s",
  "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041A": "K", "\u041C": "M",
  "\u041D": "H", "\u041E": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T",
  "\u0425": "X", "\u0406": "I",
  // Greek lookalikes
  "\u03B1": "a", "\u03B5": "e", "\u03BF": "o", "\u03C1": "p", "\u03BD": "v",
  "\u03BA": "k", "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0397": "H",
  "\u0399": "I", "\u039A": "K", "\u039C": "M", "\u039D": "N", "\u039F": "O",
  "\u03A1": "P", "\u03A4": "T", "\u03A7": "X", "\u0396": "Z",
};
const BASE64_CANDIDATE_RE = /(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])/g;
const URL_ENCODED_RE = /%[0-9A-Fa-f]{2}/;

function buildNormalizedSkeleton(text: string): {
  skeleton: string;
  toOrigStart: number[];
  toOrigEnd: number[];
  changed: boolean;
} {
  let skeleton = "";
  const toOrigStart: number[] = [];
  const toOrigEnd: number[] = [];
  let changed = false;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (ZERO_WIDTH_RE.test(ch)) {
      changed = true;
      continue;
    }
    const mapped = CONFUSABLE_MAP[ch];
    if (mapped) {
      changed = true;
      skeleton += mapped;
    } else {
      skeleton += ch;
    }
    toOrigStart.push(i);
    toOrigEnd.push(i + 1);
  }

  return { skeleton, toOrigStart, toOrigEnd, changed };
}

function tryDecodeBase64Ascii(token: string): string | null {
  if (token.length % 4 !== 0) return null;
  try {
    const decoded = Buffer.from(token, "base64").toString("utf8");
    if (decoded.length < 6) return null;
    for (let i = 0; i < decoded.length; i++) {
      const code = decoded.charCodeAt(i);
      if (code < 0x20 && code !== 0x09 && code !== 0x0a && code !== 0x0d) {
        return null;
      }
      if (code > 0x7e) return null;
    }
    return decoded;
  } catch {
    return null;
  }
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
   * Synchronous detection using local rule/checksum recognizers,
   * plus homoglyph/zero-width normalization and base64 payload inspection.
   */
  detectSync(text: string): DetectedEntity[] {
    return this.detectSyncInternal(text, true);
  }

  private detectSyncInternal(
    text: string,
    inspectEncoded: boolean,
  ): DetectedEntity[] {
    if (!text) return [];
    const raw: DetectedEntity[] = [];
    for (const recognizer of this.recognizers) {
      raw.push(...recognizer.detect(text));
    }

    if (inspectEncoded) {
      // Homoglyph & zero-width de-obfuscation pass (only when confusables are present).
      const norm = buildNormalizedSkeleton(text);
      if (norm.changed) {
        for (const recognizer of this.recognizers) {
          for (const ent of recognizer.detect(norm.skeleton)) {
            const origStart = norm.toOrigStart[ent.start];
            const origEnd = norm.toOrigEnd[ent.end - 1];
            if (origStart === undefined || origEnd === undefined) continue;
            raw.push({
              ...ent,
              value: text.slice(origStart, origEnd),
              start: origStart,
              end: origEnd,
              recognizer: `${ent.recognizer}+normalized`,
            });
          }
        }
      }

      // URL-encoded secret inspection (only flags percent-encoded tokens whose decoded form matches).
      if (URL_ENCODED_RE.test(text)) {
        const urlTokenRe = /[^\s"'<>]+/g;
        for (const match of text.matchAll(urlTokenRe)) {
          const token = match[0];
          if (!URL_ENCODED_RE.test(token)) continue;
          let decoded: string;
          try {
            decoded = decodeURIComponent(token);
          } catch {
            continue;
          }
          if (decoded === token) continue;
          const inner = this.detectSyncInternal(decoded, false);
          if (inner.length === 0) continue;
          const top = inner.reduce((a, b) =>
            sensitivityRank(b.sensitivity) > sensitivityRank(a.sensitivity)
              ? b
              : a,
          );
          const start = match.index ?? 0;
          raw.push({
            category: top.category,
            value: token,
            start,
            end: start + token.length,
            confidence: top.confidence,
            recognizer: `${top.recognizer}+urldecoded`,
            sensitivity: top.sensitivity,
          });
        }
      }

      // Base64-encoded secret inspection (only redacts when decoded text contains an entity).
      const b64Re = new RegExp(BASE64_CANDIDATE_RE.source, "g");
      for (const match of text.matchAll(b64Re)) {
        const token = match[0];
        const decoded = tryDecodeBase64Ascii(token);
        if (!decoded) continue;
        const inner = this.detectSyncInternal(decoded, false);
        if (inner.length === 0) continue;
        const top = inner.reduce((a, b) =>
          sensitivityRank(b.sensitivity) > sensitivityRank(a.sensitivity) ? b : a,
        );
        const start = match.index ?? 0;
        raw.push({
          category: top.category,
          value: token,
          start,
          end: start + token.length,
          confidence: top.confidence,
          recognizer: `${top.recognizer}+base64`,
          sensitivity: top.sensitivity,
        });
      }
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
