import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { MCPProxy } from "../src/proxy.js";
import { Authenticator, tokenExchange } from "../src/auth.js";
import { PolicyEngine } from "../src/policy.js";
import { AuditLogger } from "../src/audit.js";

describe("MCPProxy", () => {
  it("registers and lists servers", () => {
    const proxy = new MCPProxy({ servers: [{ name: "test", url: "http://localhost", tools: [{ name: "hello" }] }] });
    const servers = proxy.listServers();
    assert.equal(servers.length, 1);
    assert.equal(servers[0].name, "test");
  });

  it("lists tools across all servers", () => {
    const proxy = new MCPProxy({
      servers: [
        { name: "s1", url: "http://a", tools: [{ name: "t1" }, { name: "t2" }] },
        { name: "s2", url: "http://b", tools: [{ name: "t3" }] }
      ]
    });
    assert.equal(proxy.listTools().length, 3);
  });

  it("rejects unregistered server", async () => {
    const proxy = new MCPProxy();
    await assert.rejects(() => proxy.handleRequest({ method: "tools/call", params: { server: "unknown", tool: "x" } }));
  });
});

describe("Authenticator", () => {
  it("rejects missing auth header", async () => {
    const auth = new Authenticator();
    await assert.rejects(() => auth.authenticate({ headers: {} }));
  });

  it("decodes JWT payload", () => {
    const auth = new Authenticator();
    auth.enableTestMode();
    const header = Buffer.from(JSON.stringify({ alg: "none" })).toString("base64url");
    const payload = Buffer.from(JSON.stringify({ sub: "user@example.com", aud: "test", exp: 9999999999 })).toString("base64url");
    const token = `${header}.${payload}.`;
    const payloadData = auth.decodeJWT(token);
    assert.equal(payloadData.sub, "user@example.com");
  });
});

describe("PolicyEngine", () => {
  it("default-deny with no rules", async () => {
    const engine = new PolicyEngine({ defaultEffect: "deny" });
    const result = await engine.evaluate({ user: { sub: "u" }, server: "s", tool: "t" });
    assert.equal(result.allowed, false);
  });

  it("allows matching rule", async () => {
    const engine = new PolicyEngine({
      rules: [{ id: "r1", effect: "allow", subjects: { users: ["u"] }, servers: [{ name: "s", tools: ["t"] }] }],
      defaultEffect: "deny"
    });
    const result = await engine.evaluate({ user: { sub: "u" }, server: "s", tool: "t" });
    assert.equal(result.allowed, true);
  });

  it("denies non-matching tool", async () => {
    const engine = new PolicyEngine({
      rules: [{ id: "r1", effect: "allow", subjects: { users: ["u"] }, servers: [{ name: "s", tools: ["allowed"] }] }],
      defaultEffect: "deny"
    });
    const result = await engine.evaluate({ user: { sub: "u" }, server: "s", tool: "forbidden" });
    assert.equal(result.allowed, false);
  });

  it("supports wildcard tool matching", async () => {
    const engine = new PolicyEngine({
      rules: [{ id: "r1", effect: "allow", subjects: { users: ["u"] }, servers: [{ name: "s", tools: ["read_*"] }] }],
      defaultEffect: "deny"
    });
    const result = await engine.evaluate({ user: { sub: "u" }, server: "s", tool: "read_files" });
    assert.equal(result.allowed, true);
  });
});

describe("AuditLogger", () => {
  it("logs structured entry", () => {
    const logger = new AuditLogger();
    const entry = logger.log({ event: "test", key: "value" });
    assert.equal(entry.event, "test");
    assert.ok(entry.timestamp);
  });

  it("creates trace spans", () => {
    const logger = new AuditLogger();
    const span = logger.trace({ server: "s", tool: "t" });
    assert.ok(span.traceId);
    assert.equal(span.name, "t");
  });
});
