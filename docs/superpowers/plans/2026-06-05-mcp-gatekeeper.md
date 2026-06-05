# mcp-gatekeeper Implementation Plan

> **For agentic workers:** Use superpowers:subagent-driven-development or superpowers:executing-plans.

**Goal:** Build an open-source, provider-neutral MCP governance gateway with OAuth 2.1, tool-level RBAC, PII masking, context budget, and audit logging.

**Architecture:** Transparent proxy — agents point to `http://localhost:9300` instead of MCP server URLs. Gateway handles auth, policy, masking, and audit before forwarding to upstream MCP servers.

**Tech Stack:** Node.js 20+, ESM, `node --test`, zero runtime deps beyond standard MCP SDK. AGPL-3.0.

---

### Task 1: Core Proxy Engine

**Files:** `src/proxy.js`, `test/proxy.test.js`

- [ ] MCP protocol handler — parse JSON-RPC 2.0 messages, route by method name
- [ ] Upstream MCP server connection pool with health checks
- [ ] Request/response passthrough with sub-millisecond overhead
- [ ] Streamable HTTP transport support (SSE fallback)

### Task 2: Authentication Layer

**Files:** `src/auth.js`, `test/auth.test.js`

- [ ] OAuth 2.1 + PKCE validator — JWT verification, audience binding, scope extraction
- [ ] Multi-provider support: Okta, Entra ID, Keycloak, Google Workspace
- [ ] Token Exchange (RFC 8693) — never pass through upstream user tokens
- [ ] DPoP (RFC 9449) proof-of-possession binding

### Task 3: Policy Engine

**Files:** `src/policy.js`, `test/policy.test.js`

- [ ] YAML policy-as-code loader with default-deny posture
- [ ] Tool-level RBAC — per-tool, per-parameter allow/deny
- [ ] Context budget manager — max tools per request, max token spend
- [ ] Rate limiting — per-user, per-server

### Task 4: Data Protection

**Files:** `src/masking.js`, `test/masking.test.js`

- [ ] PII masking via Presidio (inline regex fallback)
- [ ] Secret/API key detection and redaction
- [ ] Masking before audit guarantee — masking hooks always fire before audit hooks

### Task 5: Audit & Observability

**Files:** `src/audit.js`, `test/audit.test.js`

- [ ] Structured JSONL audit logs with correlation IDs
- [ ] OpenTelemetry trace spans per tool invocation
- [ ] Prometheus metrics — request count, latency, error rate
- [ ] SIEM-ready output (Splunk HEC, Elasticsearch bulk)

### Task 6: CLI + Docker + K8s

**Files:** `bin/mcp-gatekeeper.js`, `Dockerfile`, `k8s/`

- [ ] CLI: `mcp-gatekeeper --config .mcp-gatekeeper.yml`
- [ ] Docker image: Alpine-based, <100MB
- [ ] K8s sidecar manifest for pairing with agent pods

### Task 7: Release Assets

**Files:** `README.md`, `README.zh-CN.md`, `LAUNCH.md`, `.github/workflows/ci.yml`, `LICENSE`, `package.json`

- [ ] Bilingual documentation with quick-start, policy examples
- [ ] GitHub Actions CI (test on Node 18, 20, 22)
- [ ] Launch copy targeting HN, Reddit (r/ClaudeCode, r/MCP), V2EX
