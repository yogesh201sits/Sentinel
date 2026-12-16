import type {
  DetectedEntity,
  EntityCategory,
  SensitivityLevel,
} from "@sentinel/core";

export interface Recognizer {
  name: string;
  category: EntityCategory;
  sensitivity: SensitivityLevel;
  detect(text: string): DetectedEntity[];
}

/**
 * Luhn checksum validation for credit card numbers.
 */
export function isValidLuhn(digits: string): boolean {
  const clean = digits.replace(/\D/g, "");
  if (clean.length < 13 || clean.length > 19) return false;

  let sum = 0;
  let shouldDouble = false;
  for (let i = clean.length - 1; i >= 0; i--) {
    let digit = Number.parseInt(clean[i]!, 10);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

function regexMatches(
  text: string,
  pattern: RegExp,
  category: EntityCategory,
  sensitivity: SensitivityLevel,
  recognizer: string,
  confidence: number,
  validator?: (match: string) => boolean,
): DetectedEntity[] {
  const flags = pattern.flags.includes("g")
    ? pattern.flags
    : `${pattern.flags}g`;
  const re = new RegExp(pattern.source, flags);
  const results: DetectedEntity[] = [];

  for (const match of text.matchAll(re)) {
    const value = match[0];
    const start = match.index ?? 0;
    if (validator && !validator(value)) continue;
    results.push({
      category,
      value,
      start,
      end: start + value.length,
      confidence,
      recognizer,
      sensitivity,
    });
  }
  return results;
}

export class RegexRecognizer implements Recognizer {
  public readonly name: string;
  public readonly category: EntityCategory;
  public readonly sensitivity: SensitivityLevel;
  private readonly pattern: RegExp;
  private readonly confidence: number;
  private readonly validator?: (match: string) => boolean;

  constructor(opts: {
    name: string;
    category: EntityCategory;
    sensitivity: SensitivityLevel;
    pattern: RegExp;
    confidence?: number;
    validator?: (match: string) => boolean;
  }) {
    this.name = opts.name;
    this.category = opts.category;
    this.sensitivity = opts.sensitivity;
    this.pattern = opts.pattern;
    this.confidence = opts.confidence ?? 0.9;
    this.validator = opts.validator;
  }

  detect(text: string): DetectedEntity[] {
    return regexMatches(
      text,
      this.pattern,
      this.category,
      this.sensitivity,
      this.name,
      this.confidence,
      this.validator,
    );
  }
}

export function createDefaultRecognizers(): Recognizer[] {
  return [
    new RegexRecognizer({
      name: "email-regex",
      category: "EMAIL",
      sensitivity: "CONFIDENTIAL",
      pattern: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g,
      confidence: 0.95,
    }),
    new RegexRecognizer({
      name: "phone-regex",
      category: "PHONE",
      sensitivity: "CONFIDENTIAL",
      pattern: /(?:\+?\d{1,3}[\s-]?)?(?:\(?\d{3}\)?[\s-]?|\d{5}[\s-]?)\d{3}[\s-]?\d{4}\b/g,
      confidence: 0.85,
      validator: (m) => {
        const digits = m.replace(/\D/g, "");
        return digits.length >= 10 && digits.length <= 13;
      },
    }),
    new RegexRecognizer({
      name: "salary-regex",
      category: "SALARY",
      sensitivity: "RESTRICTED",
      pattern:
        /(?:₹|INR\s?|\$|USD\s?)\d{1,3}(?:,\d{2,3})+(?:\.\d{1,2})?|\b(?:salary|compensation|ctc|pay)\s*(?:is|:|=)\s*(?:₹|INR\s?|\$|USD\s?)?[\d,]+(?:\s*(?:LPA|lakh|lakhs|per\s+annum|\/year))?/gi,
      confidence: 0.93,
    }),
    new RegexRecognizer({
      name: "api-key-regex",
      category: "API_KEY",
      sensitivity: "SECRET",
      pattern:
        /\b(?:sk-(?:test|live|proj)?-[A-Za-z0-9_-]{6,}|pk_(?:test|live)_[A-Za-z0-9_-]{6,}|ghp_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._-]{16,})\b/g,
      confidence: 0.98,
    }),
    new RegexRecognizer({
      name: "password-regex",
      category: "PASSWORD",
      sensitivity: "SECRET",
      pattern:
        /\b(?:password|passwd|secret_token|api_secret)\s*[:=]\s*["']?[^\s"']{4,}["']?/gi,
      confidence: 0.92,
    }),
    new RegexRecognizer({
      name: "bank-account-regex",
      category: "BANK_ACCOUNT",
      sensitivity: "RESTRICTED",
      pattern:
        /\b(?:bank\s*(?:account|acct)|account\s*(?:no|number|#))\s*[:=#-]?\s*\d{9,18}\b/gi,
      confidence: 0.9,
    }),
    new RegexRecognizer({
      name: "credit-card-regex",
      category: "CREDIT_CARD",
      sensitivity: "RESTRICTED",
      pattern: /\b(?:\d[ -]*?){13,19}\b/g,
      confidence: 0.95,
      validator: isValidLuhn,
    }),
    new RegexRecognizer({
      name: "ssn-regex",
      category: "SSN",
      sensitivity: "RESTRICTED",
      pattern: /\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g,
      confidence: 0.95,
    }),
  ];
}
