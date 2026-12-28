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
 * Rejects degenerate all-identical digit strings (e.g. nil UUID segments).
 */
export function isValidLuhn(digits: string): boolean {
  const clean = digits.replace(/\D/g, "");
  if (clean.length < 13 || clean.length > 19) return false;
  if (/^(\d)\1+$/.test(clean)) return false;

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

/**
 * ISO 13616 MOD-97 checksum validation for IBANs.
 */
export function isValidIban(candidate: string): boolean {
  const clean = candidate.replace(/\s+/g, "").toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(clean)) return false;
  const rearranged = clean.slice(4) + clean.slice(0, 4);
  let remainder = 0;
  for (const ch of rearranged) {
    const code = ch.charCodeAt(0);
    const digits = code >= 65 && code <= 90 ? String(code - 55) : ch;
    for (const d of digits) {
      remainder = (remainder * 10 + Number.parseInt(d, 10)) % 97;
    }
  }
  return remainder === 1;
}

const VERHOEFF_D = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
  [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
  [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
  [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
  [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
  [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
  [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
  [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
  [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];
const VERHOEFF_P = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
  [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
  [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
  [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
  [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
  [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
  [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

/**
 * Verhoeff checksum validation for Indian Aadhaar numbers (12 digits, starts with 2-9).
 */
export function isValidVerhoeff(candidate: string): boolean {
  const clean = candidate.replace(/\D/g, "");
  if (!/^[2-9]\d{11}$/.test(clean)) return false;
  let c = 0;
  for (let i = 0; i < clean.length; i++) {
    const digit = Number.parseInt(clean[clean.length - 1 - i]!, 10);
    c = VERHOEFF_D[c]![VERHOEFF_P[i % 8]![digit]!]!;
  }
  return c === 0;
}

/**
 * Luhn checksum validation for 9-digit Canadian SIN numbers.
 */
export function isValidCaSin(candidate: string): boolean {
  const clean = candidate.replace(/\D/g, "");
  if (!/^\d{9}$/.test(clean) || /^(\d)\1+$/.test(clean)) return false;
  let sum = 0;
  for (let i = 0; i < 9; i++) {
    let digit = Number.parseInt(clean[i]!, 10);
    if (i % 2 === 1) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
  }
  return sum % 10 === 0;
}

/**
 * Shannon entropy (bits per character) for filtering high-entropy secrets.
 */
export function shannonEntropy(value: string): number {
  if (value.length === 0) return 0;
  const counts = new Map<string, number>();
  for (const ch of value) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / value.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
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
      // Require either a leading '+' country code or phone punctuation separators
      // so bare 10-digit integers (e.g. Unix timestamps) are not flagged.
      pattern:
        /(?:\+\d{1,3}[\s.-]?(?:\(?\d{1,4}\)?[\s.-]?){1,4}\d{2,10}|(?:\(\d{3}\)[\s.-]?|\b\d{3}[\s.-])\d{3}[\s.-]\d{4})\b/g,
      confidence: 0.85,
      validator: (m) => {
        const digits = m.replace(/\D/g, "");
        if (digits.length < 10 || digits.length > 15) return false;
        return !/^(\d)\1+$/.test(digits);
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
        /(?:\b(?:(?:sk|pk|rk)[-_](?:test|live|proj|ant)[-_][A-Za-z0-9_-]{6,}|sk[-_][A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[0-9A-Za-z_-]{20,}|hf_[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|ya29\.[0-9A-Za-z_-]{20,}|AIza[0-9A-Za-z_-]{35}|(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}|AccountKey=[A-Za-z0-9+/]{32,}={0,2}|Bearer\s+[A-Za-z0-9._-]{12,})\b|https:\/\/hooks\.slack\.com\/services\/T[0-9A-Z]{8,}\/B[0-9A-Z]{8,}\/[0-9A-Za-z]{20,}|\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*)/g,
      confidence: 0.98,
    }),
    new RegexRecognizer({
      name: "high-entropy-secret-regex",
      category: "API_KEY",
      sensitivity: "SECRET",
      pattern:
        /["']?\b(?:token|key|auth|credential|webhook_secret|signing_secret)\b["']?\s*[:=]\s*["']?([A-Za-z0-9_\-+/=]{16,})["']?/gi,
      confidence: 0.88,
      validator: (match) => {
        const sepIdx = match.search(/[:=]/);
        if (sepIdx === -1) return false;
        const val = match.slice(sepIdx + 1).trim().replace(/^["']|["']$/g, "");
        return val.length >= 16 && shannonEntropy(val) >= 3.2;
      },
    }),
    new RegexRecognizer({
      name: "pem-private-key-regex",
      category: "API_KEY",
      sensitivity: "SECRET",
      pattern:
        /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----)?/g,
      confidence: 0.99,
    }),
    new RegexRecognizer({
      name: "url-credential-regex",
      category: "PASSWORD",
      sensitivity: "SECRET",
      pattern:
        /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|https?):\/\/[^/\s:@]+:[^/\s@]+@[^\s"'<>]+/gi,
      confidence: 0.96,
    }),
    new RegexRecognizer({
      name: "password-regex",
      category: "PASSWORD",
      sensitivity: "SECRET",
      pattern:
        /["']?\b(?:[A-Za-z0-9_]*(?:password|passwd|passphrase|db_pass|secret_token|api_secret|api[-_]?key|access[-_]?key|access[-_]?token|auth[-_]?token|refresh[-_]?token|session[-_]?token|bearer[-_]?token|client_secret|private_key)|secret)\b["']?\s*[:=]\s*["']?[^\s"'&,}]{4,}["']?/gi,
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
      name: "iban-regex",
      category: "BANK_ACCOUNT",
      sensitivity: "RESTRICTED",
      pattern: /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b/g,
      confidence: 0.95,
      validator: isValidIban,
    }),
    new RegexRecognizer({
      name: "credit-card-regex",
      category: "CREDIT_CARD",
      sensitivity: "RESTRICTED",
      // Avoid matching inside hyphenated hex/UUID tokens; support thin-space separators.
      pattern: /(?<![A-Fa-f0-9-])\d(?:[ \u2009-]?\d){12,18}(?![A-Fa-f0-9-])/g,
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
    new RegexRecognizer({
      name: "india-pan-regex",
      category: "TAX_ID",
      sensitivity: "RESTRICTED",
      pattern: /\b[A-Z]{5}\d{4}[A-Z]\b/g,
      confidence: 0.94,
    }),
    new RegexRecognizer({
      name: "india-aadhaar-regex",
      category: "SSN",
      sensitivity: "RESTRICTED",
      pattern: /\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b/g,
      confidence: 0.94,
      validator: isValidVerhoeff,
    }),
    new RegexRecognizer({
      name: "uk-nino-regex",
      category: "SSN",
      sensitivity: "RESTRICTED",
      pattern:
        /\b(?!BG|GB|NK|KN|TN|NT|ZZ)[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-D]\b/g,
      confidence: 0.92,
    }),
    new RegexRecognizer({
      name: "canada-sin-regex",
      category: "SSN",
      sensitivity: "RESTRICTED",
      pattern: /\b\d{3}-\d{3}-\d{3}\b/g,
      confidence: 0.92,
      validator: isValidCaSin,
    }),
    new RegexRecognizer({
      name: "crypto-wallet-regex",
      category: "BANK_ACCOUNT",
      sensitivity: "RESTRICTED",
      pattern:
        /(?<![0-9A-Fa-f])0x[0-9a-fA-F]{40}(?![0-9A-Fa-f])|\bbc1[ac-hj-np-z02-9]{11,71}\b/g,
      confidence: 0.91,
    }),
  ];
}
