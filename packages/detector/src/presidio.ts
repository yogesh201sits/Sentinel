import type {
  DetectedEntity,
  EntityCategory,
  SensitivityLevel,
} from "@sentinel/core";

interface PresidioAnalyzeResult {
  entity_type: string;
  start: number;
  end: number;
  score: number;
}

const PRESIDIO_CATEGORY_MAP: Record<
  string,
  { category: EntityCategory; sensitivity: SensitivityLevel }
> = {
  EMAIL_ADDRESS: { category: "EMAIL", sensitivity: "CONFIDENTIAL" },
  PHONE_NUMBER: { category: "PHONE", sensitivity: "CONFIDENTIAL" },
  CREDIT_CARD: { category: "CREDIT_CARD", sensitivity: "RESTRICTED" },
  US_SSN: { category: "SSN", sensitivity: "RESTRICTED" },
  IBAN_CODE: { category: "BANK_ACCOUNT", sensitivity: "RESTRICTED" },
  PERSON: { category: "PERSON_NAME", sensitivity: "INTERNAL" },
  SALARY: { category: "SALARY", sensitivity: "RESTRICTED" },
  API_KEY: { category: "API_KEY", sensitivity: "SECRET" },
};

export interface PresidioClientOptions {
  baseUrl: string;
  timeoutMs?: number;
  language?: string;
}

/**
 * Optional HTTP adapter for Microsoft Presidio analyzer service.
 */
export class PresidioClient {
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly language: string;

  constructor(options: PresidioClientOptions) {
    this.baseUrl = options.baseUrl.replace(/\/$/, "");
    this.timeoutMs = options.timeoutMs ?? 1500;
    this.language = options.language ?? "en";
  }

  async analyze(text: string): Promise<DetectedEntity[]> {
    if (!text.trim()) return [];

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const res = await fetch(`${this.baseUrl}/analyze`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text,
          language: this.language,
        }),
        signal: controller.signal,
      });

      if (!res.ok) return [];

      const items = (await res.json()) as PresidioAnalyzeResult[];
      const entities: DetectedEntity[] = [];
      for (const item of items) {
        const mapped = PRESIDIO_CATEGORY_MAP[item.entity_type];
        if (!mapped) continue;
        entities.push({
          category: mapped.category,
          value: text.slice(item.start, item.end),
          start: item.start,
          end: item.end,
          confidence: item.score,
          recognizer: `presidio:${item.entity_type}`,
          sensitivity: mapped.sensitivity,
        });
      }
      return entities;
    } catch {
      // Graceful fallback when Presidio sidecar is offline
      return [];
    } finally {
      clearTimeout(timer);
    }
  }
}
