# mcp-gatekeeper Design Specification

## Overview

`mcp-gatekeeper` is an open-source, provider-neutral MCP governance gateway. It sits between AI coding agents (Claude Code, Codex, Cursor) and MCP servers, enforcing OAuth 2.1 authentication, tool-level RBAC, PII masking, context budget management, and structured audit logging.

## Motivation

42 MCP gateway projects exist (19 open-source, 23 commercial) but zero combine all of: enterprise auth (OAuth 2.1 + SAML/OIDC + Token Exchange), tool-level RBAC, context budget management, PII masking, and CoSAI-compliant audit chains. 37% of organizations have deployed AI agents but only 3% have security controls (Gravitee 2026). CoSAI Agent IAM framework (9 principles) published March 2026 — zero implementations exist yet.

## Architecture

```
Agent Client ──→ [mcp-gatekeeper] ──→ MCP Servers
                   │
     ┌─────────────┼─────────────┐
     │ Auth        │ Policy      │ Audit
     │ OAuth 2.1   │ YAML/OPA    │ JSONL
     │ RFC 8693    │ RBAC/ABAC   │ OTel
     │ DPoP        │ Budget      │ SIEM
     └─────────────┴─────────────┘
```

### Three-tier pipeline

**L1: Authentication** — OAuth 2.1 + DPoP, Token Exchange (RFC 8693), Okta/Entra/Keycloak/Google IdP support.

**L2: Policy Enforcement** — YAML policy-as-code, tool-level RBAC, context budget (max tools, max token spend), rate limiting, PII masking (Presidio).

**L3: Audit & Observability** — Structured JSONL logs, OTel traces, Prometheus metrics, SIEM-ready output.

### Config example

```yaml
# .mcp-gatekeeper.yml
identity:
  providers:
    - type: okta
      issuer: https://company.okta.com/oauth2/default

policies:
  - id: devs-readonly
    subjects: { groups: [developers] }
    effect: allow
    servers:
      - name: github-mcp
        tools: [read_*, list_*]
    budget: { max_tokens_per_request: 4000, max_tools: 5 }

audit:
  output: stdout  # stdout | file | splunk | elastic
  format: jsonl
  include: [user, groups, server, tool, decision, correlation_id]

masking:
  enabled: true
  entities: [PERSON, EMAIL_ADDRESS, PHONE_NUMBER, CREDIT_CARD]
```

## Distribution

Single binary (Node.js), Docker image, K8s sidecar. Runs as a transparent proxy — agents point to gateway URL instead of MCP server URLs directly.

## Performance targets

| Metric | Target |
|--------|--------|
| Auth overhead | < 5ms |
| Policy evaluation | < 1ms per request |
| Audit log emission | async, zero blocking |
| Memory baseline | < 50MB |

## Tech Stack

Node.js 20+, ESM, `node --test`, zero runtime dependencies beyond standard MCP SDK.

## License

AGPL-3.0
