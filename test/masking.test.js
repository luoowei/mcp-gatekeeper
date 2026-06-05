import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { maskPII, maskSecrets, maskAll, hashSensitiveValue } from "../src/masking.js";

describe("maskPII", () => {
  it("masks email addresses", () => {
    const r = maskPII("Contact: alice@example.com");
    assert.ok(r.includes("***"));
    assert.ok(!r.includes("alice@example.com"));
  });
  it("masks credit card numbers", () => {
    const r = maskPII("Card: 4111-1111-1111-1111");
    assert.ok(r.includes("****-****-****-****"));
    assert.ok(!r.includes("4111"));
  });
  it("masks SSN", () => {
    const r = maskPII("SSN: 123-45-6789");
    assert.ok(r.includes("***-**-****"));
  });
  it("passes through clean text", () => {
    const r = maskPII("Hello world");
    assert.equal(r, "Hello world");
  });
});

describe("maskSecrets", () => {
  it("masks OpenAI keys", () => {
    const r = maskSecrets("Bearer sk-proj-abc123def456ghijklmno567890pqrstuvwxyz");
    assert.ok(r.includes("***REDACTED***"));
  });
  it("masks GitHub tokens", () => {
    const r = maskSecrets("GITHUB_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz1234567890");
    assert.ok(r.includes("***REDACTED***"));
  });
  it("masks generic API keys", () => {
    const r = maskSecrets("api_key=abcdefghijklmnopqrstuvwxyz12345");
    assert.ok(r.includes("***REDACTED***"));
  });
});

describe("maskAll guarantees masking-before-audit", () => {
  it("masks both PII and secrets", () => {
    const input = "Log: user=bob@test.com, key=sk-ant-api1234567890abcdefghijklmnopqrstuv";
    const r = maskAll(input);
    assert.ok(!r.includes("bob@test.com"));
    assert.ok(!r.includes("sk-ant-api"));
    assert.ok(r.includes("***"));
  });
});

describe("hashSensitiveValue", () => {
  it("produces deterministic hash", () => {
    const a = hashSensitiveValue("secret-token-abc");
    const b = hashSensitiveValue("secret-token-abc");
    assert.equal(a, b);
  });
});
