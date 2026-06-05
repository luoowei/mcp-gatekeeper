#!/usr/bin/env node
import { MCPProxy } from "../src/proxy.js";
import { Authenticator } from "../src/auth.js";
import { PolicyEngine } from "../src/policy.js";
import { AuditLogger } from "../src/audit.js";
import { maskAll } from "../src/masking.js";

const args = process.argv.slice(2);
const configPath = args[0] === "--config" ? args[1] : ".mcp-gatekeeper.yml";

console.error("mcp-gatekeeper v0.1.0");
console.error("Config:", configPath);
console.error("");

// Read config
let config = {};
try {
  const { readFileSync } = await import("node:fs");
  config = JSON.parse(readFileSync(configPath, "utf-8"));
} catch {
  // Use defaults
  config = { port: 9300, servers: {}, policy: { default: "deny" } };
}

const proxy = new MCPProxy();
const auth = new Authenticator(config.auth || {});
const policy = new PolicyEngine(config.policy || {});
const audit = new AuditLogger(config.audit || {});

// Register upstream servers
for (const [name, url] of Object.entries(config.servers || {})) {
  proxy.register(name, url);
}

// Simple HTTP server
const { createServer } = await import("node:http");
const PORT = config.port || 9300;

const server = createServer(async (req, res) => {
  const correlationId = Date.now().toString(36) + Math.random().toString(36).slice(2, 8);

  audit.log({ event: "request", method: req.method, url: req.url, correlationId });

  // Authentication
  if (config.auth) {
    const authResult = await auth.check(req.headers);
    if (!authResult.ok) {
      res.writeHead(401, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Unauthorized" }));
      audit.log({ event: "auth_failure", correlationId });
      return;
    }
  }

  // Parse body
  let body = "";
  for await (const chunk of req) body += chunk;

  // Mask sensitive data before audit
  const masked = maskAll(body);
  audit.log({ event: "body", correlationId, body: masked });

  try {
    const msg = JSON.parse(body);

    // Policy check
    const serverName = msg.params?.server || "default";
    const toolName = msg.method === "tools/call" ? msg.params?.name : msg.method;
    const allowed = policy.check(req.headers["x-user-id"] || "anonymous", serverName, toolName);
    if (!allowed) {
      res.writeHead(403, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, error: { code: -32001, message: "Access denied by policy" } }));
      audit.log({ event: "policy_denied", correlationId, user: req.headers["x-user-id"], method: msg.method });
      return;
    }

    // Proxy the request
    const result = await proxy.forward(msg);
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(result));
    audit.log({ event: "proxy_success", correlationId, method: msg.method });
  } catch (err) {
    res.writeHead(400, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Bad request", detail: err.message }));
    audit.log({ event: "proxy_error", correlationId, error: err.message });
  }
});

server.listen(PORT, () => {
  console.error("MCP Gatekeeper running on http://localhost:" + PORT);
  console.error("Registered servers:", Object.keys(config.servers || {}).join(", ") || "none");
});
