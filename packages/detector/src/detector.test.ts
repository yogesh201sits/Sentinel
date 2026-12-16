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
});
