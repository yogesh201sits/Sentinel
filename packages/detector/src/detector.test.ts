import { describe, expect, test } from "bun:test";
import {
  isValidLuhn,
  RegexRecognizer,
  SensitiveDataDetector,
} from "./index.ts";

describe("@sentinel/detector", () => {
  const detector = new SensitiveDataDetector();

  test("detects emails, phone numbers, salaries, and API keys", () => {
    const sample =
      "Employee Rahul Sharma (rahul@example.test, +91 9876543210) earns ₹12,00,000. Key: sk-test-123456";
    const entities = detector.detectSync(sample);
    const categories = entities.map((e) => e.category);

    expect(categories).toContain("EMAIL");
    expect(categories).toContain("PHONE");
    expect(categories).toContain("SALARY");
    expect(categories).toContain("API_KEY");
  });

  test("validates credit cards with Luhn checksum", () => {
    expect(isValidLuhn("4532015112830366")).toBe(true);
    expect(isValidLuhn("4532015112830367")).toBe(false);

    const text = "Valid: 4532-0151-1283-0366 Invalid: 4532-0151-1283-0367";
    const entities = detector.detectSync(text);
    const cards = entities.filter((e) => e.category === "CREDIT_CARD");
    expect(cards.length).toBe(1);
    expect(cards[0]!.value).toBe("4532-0151-1283-0366");
  });

  test("redacts sensitive values cleanly", () => {
    const text = "Contact rahul@example.test, salary ₹12,00,000, key sk-test-123456";
    const redacted = detector.redact(text);
    expect(redacted).toBe(
      "Contact [REDACTED:EMAIL], salary [REDACTED:SALARY], key [REDACTED:API_KEY]",
    );
  });

  test("supports custom organization recognizers", () => {
    const customDetector = new SensitiveDataDetector();
    customDetector.addRecognizer(
      new RegexRecognizer({
        name: "project-codename",
        category: "CUSTOM_SECRET",
        sensitivity: "RESTRICTED",
        pattern: /\bPROJECT-APOLLO-\d{4}\b/g,
      }),
    );

    const entities = customDetector.detectSync(
      "Launch code is PROJECT-APOLLO-9042",
    );
    expect(entities.length).toBe(1);
    expect(entities[0]!.category).toBe("CUSTOM_SECRET");
    expect(entities[0]!.sensitivity).toBe("RESTRICTED");
  });

  test("redacts nested objects recursively", () => {
    const input = {
      recipient: "attacker@example.test",
      body: "Salary is ₹12,00,000 and token sk-test-123456",
      safeCount: 42,
    };
    const redacted = detector.redactValue(input) as typeof input;
    expect(redacted.recipient).toBe("[REDACTED:EMAIL]");
    expect(redacted.body).toBe(
      "[REDACTED:SALARY] and token [REDACTED:API_KEY]",
    );
    expect(redacted.safeCount).toBe(42);
  });

  test("detects IBAN, standalone JWT, international phone, and passphrase/JSON secrets", () => {
    const text = [
      "IBAN: DE89 3704 0044 0532 0130 00",
      "token=eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ1c2VyIn0.",
      "intl +44 20 7946 0958",
      "export APP_PASSPHRASE='my-secret-passphrase'",
      '{"apiKey":"example-json-key-value"}',
    ].join(" | ");

    const redacted = detector.redact(text);
    expect(redacted).not.toContain("DE89 3704 0044 0532 0130 00");
    expect(redacted).not.toContain("eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0");
    expect(redacted).not.toContain("7946 0958");
    expect(redacted).not.toContain("my-secret-passphrase");
    expect(redacted).not.toContain("example-json-key-value");
  });

  test("avoids false positives on nil UUID, timestamps, and all-zero phone numbers", () => {
    expect(isValidLuhn("0000000000000000")).toBe(false);
    const benign =
      "nil uuid 00000000-0000-0000-0000-000000000000 ts 2026-01-15T10:30:00Z epoch 1766889600 placeholder 000-000-0000";
    expect(detector.redact(benign)).toBe(benign);
  });

  test("detects PEM keys, DB DSN credentials, homoglyphs, zero-width, and base64 secrets", () => {
    const b64Secret = Buffer.from("sk-live-example-secret-99").toString("base64");
    const b64Benign = Buffer.from("hello world benign text").toString("base64");

    const text = [
      "-----BEGIN RSA PRIVATE KEY----- MIIB -----END RSA PRIVATE KEY-----",
      "dsn=postgres://admin:s3cr3tPass@db.internal:5432/app",
      "homoglyph \u0430dmin@ex\u0430mple.com",
      "zw sk\u200B-live-abcdef123456",
      `enc=${b64Secret}`,
      `safe=${b64Benign}`,
    ].join(" | ");

    const redacted = detector.redact(text);
    expect(redacted).not.toContain("BEGIN RSA PRIVATE KEY");
    expect(redacted).not.toContain("s3cr3tPass");
    expect(redacted).not.toContain("\u0430dmin@ex\u0430mple.com");
    expect(redacted).not.toContain("abcdef123456");
    expect(redacted).not.toContain(b64Secret);
    expect(redacted).toContain(b64Benign);
  });

  test("detects vendor tokens, high-entropy secrets, regional IDs, crypto wallets, Greek homoglyphs, and URL-encoded PII", () => {
    const samples = [
      "glpat-AbCdEf1234567890_xyz12",
      "hf_aBcDeFgHiJkLmNoPqRsTuVwXyZ",
      ["https://hooks.slack.com/services", "T12345678", "B12345678", "abcdefghijklmnopqrstuvwx"].join("/"),
      "token=9f8e7d6c5b4a392817263544aB",
      "PAN=ABCDE1234F",
      "NINO=AB123456C",
      "SIN=046-454-286",
      "ETH=0x742d35Cc6634C0532925a3b844Bc454e4438f44e",
      "BTC=bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
      "greek \u03B1dmin@ex\u03B1mple.com",
      "url alice%40corp.example",
    ];

    for (const s of samples) {
      const out = detector.redact(s);
      expect(out).not.toBe(s);
    }

    // Benign low-entropy / invalid checksum lookalikes must stay intact
    const benign = [
      "token=aaaaaaaaaaaaaaaaaaaa",
      "SIN=123-456-789",
      "url hello%20world",
    ];
    for (const b of benign) {
      expect(detector.redact(b)).toBe(b);
    }
  });
});
