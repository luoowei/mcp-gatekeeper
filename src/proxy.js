/**
 * MCP Proxy Engine — transparent passthrough with policy injection points.
 * Parses JSON-RPC 2.0 MCP messages, routes to upstream servers, enforces policy.
 */
import { randomUUID } from "node:crypto";

export class MCPProxy {
  constructor({ servers = [], auth, policy, audit } = {}) {
    this.servers = new Map(servers.map(s => [s.name, s]));
    this.auth = auth;
    this.policy = policy;
    this.audit = audit;
  }

  registerServer(name, config) {
    this.servers.set(name, { name, ...config });
  }

  unregisterServer(name) {
    this.servers.delete(name);
  }

  listTools() {
    const tools = [];
    for (const [serverName, server] of this.servers) {
      for (const tool of (server.tools || [])) {
        tools.push({ server: serverName, name: tool.name, description: tool.description });
      }
    }
    return tools;
  }

  listServers() {
    return [...this.servers.entries()].map(([name, s]) => ({
      name, transport: s.transport || "http", url: s.url, toolCount: (s.tools || []).length
    }));
  }

  async handleRequest(request) {
    const startTime = Date.now();
    const correlationId = randomUUID();

    try {
      if (this.auth) {
        const identity = await this.auth.authenticate(request);
        request.identity = identity;
        this.audit?.log({ event: "auth_success", correlationId, user: identity.sub });
      }
    } catch (err) {
      this.audit?.log({ event: "auth_failure", correlationId, error: err.message });
      throw err;
    }

    const { method, params } = request;

    if (method === "tools/list") {
      return this.listTools();
    }
    if (method === "tools/call") {
      const { server: serverName, tool: toolName, arguments: args } = params;
      if (this.policy) {
        const decision = await this.policy.evaluate({
          user: request.identity, server: serverName, tool: toolName, args
        });
        if (!decision.allowed) {
          this.audit?.log({ event: "policy_deny", correlationId, server: serverName, tool: toolName, reason: decision.reason });
          throw new Error(`Access denied: ${decision.reason}`);
        }
      }
      const server = this.servers.get(serverName);
      if (!server) throw new Error(`Unknown server: ${serverName}`);
      const response = await this.forwardToServer(server, toolName, args);
      const latency = Date.now() - startTime;
      this.audit?.log({ event: "tool_call", correlationId, server: serverName, tool: toolName, latency_ms: latency, user: request.identity?.sub });
      return response;
    }
    throw new Error(`Unknown method: ${method}`);
  }

  async forwardToServer(server, toolName, args, timeoutMs = 30000) {
    const url = `${server.url}/tools/${toolName}`;
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), timeoutMs);
    try {
      const resp = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ arguments: args }),
        signal: ac.signal,
      });
      if (!resp.ok) throw new Error(`Upstream error: ${resp.status} ${resp.statusText}`);
      return await resp.json();
    } catch (err) {
      if (err.name === "AbortError") throw new Error(`Timeout calling ${server.name}/${toolName} after ${timeoutMs}ms`);
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }
}
