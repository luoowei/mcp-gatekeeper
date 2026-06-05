# mcp-gatekeeper

Provider-neutral MCP governance gateway. OAuth 2.1, tool-level RBAC, PII masking, context budget management, CoSAI-compliant audit logging.

```bash
npx --yes git+https://github.com/luoowei/mcp-gatekeeper.git
```

## Why

37% of organizations have deployed AI agents but only 3% have security controls. 88% report AI agent security incidents. 53% of MCP servers use static credentials. CoSAI Agent IAM framework (9 principles) published March 2026 — zero implementations exist yet.

## What it does

- OAuth 2.1 + DPoP authentication (Okta, Entra, Keycloak, Google)
- YAML policy-as-code with tool-level RBAC and default-deny
- Context budget management (max tools, max token spend)
- PII/secret masking before audit (Presidio)
- Structured JSONL audit logs with correlation IDs
- OpenTelemetry traces + Prometheus metrics

## Quick start

```yaml
# .mcp-gatekeeper.yml
identity:
  providers:
    - type: okta; issuer: https://company.okta.com/oauth2/default
policies:
  - id: devs-readonly
    subjects: { groups: [developers] }
    effect: allow
    servers:
      - name: github-mcp; tools: [read_*, list_*]
    budget: { max_tokens_per_request: 4000, max_tools: 5 }
```

```bash
mcp-gatekeeper --config .mcp-gatekeeper.yml
```

## License

AGPL-3.0
