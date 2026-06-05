# mcp-gatekeeper

**语言：** [English](README.md) | 简体中文

供应商中立的 MCP 治理网关。提供 OAuth 2.1 认证、工具级 RBAC、PII 脱敏、上下文预算管理和符合 CoSAI 标准的审计日志。

```bash
npx --yes git+https://github.com/luoowei/mcp-gatekeeper.git
```

## 为什么需要它

42 个 MCP 网关项目存在但没有任何一个同时结合：企业认证（OAuth 2.1 + SAML/OIDC + Token Exchange）、工具级 RBAC、上下文预算管理、PII 脱敏和 CoSAI 合规的审计链。37% 的组织已部署 AI Agent，但仅 3% 拥有安全控制。53% 的 MCP 服务器仍使用静态凭据。

## 功能

- **认证层** -- OAuth 2.1 + DPoP，多身份提供者支持（Okta、Entra、Keycloak、Google）
- **策略引擎** -- YAML policy-as-code，默认拒绝，工具级 RBAC，上下文预算，速率限制
- **数据保护** -- PII 脱敏（邮箱/信用卡/身份证号）+ API 密钥/令牌检测
- **审计日志** -- 结构化 JSONL，关联 ID 追踪，OpenTelemetry 兼容，SIEM 就绪
- **部署模式** -- 单二进制 + Docker 镜像 + K8s sidecar

## 快速开始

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
```

```bash
npx mcp-gatekeeper --config .mcp-gatekeeper.yml
```

## 许可证

AGPL-3.0
