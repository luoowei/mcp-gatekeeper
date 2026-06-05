/**
 * Policy Engine — YAML policy-as-code with default-deny posture.
 * Tool-level RBAC, context budget management, rate limiting.
 */
export class PolicyEngine {
  constructor({ rules = [], defaultEffect = "deny" } = {}) {
    this.rules = rules;
    this.defaultEffect = defaultEffect;
    this.budgets = new Map(); // user -> { tokens, tools }
    this.rateLimits = new Map(); // user:server -> { count, reset }
  }

  addRule(rule) { this.rules.push(rule); }

  async evaluate({ user, server, tool, args }) {
    const userId = user?.sub || "anonymous";
    const userGroups = user?.groups || [];

    if (!this.checkBudget(userId)) {
      return { allowed: false, reason: "Context budget exceeded", ruleId: "budget" };
    }
    if (!this.checkRateLimit(`${userId}:${server}`)) {
      return { allowed: false, reason: "Rate limit exceeded", ruleId: "rate_limit" };
    }

    for (const rule of this.rules) {
      if (!this.matchSubject(rule, userId, userGroups)) continue;
      if (!this.matchServer(rule, server)) continue;
      if (!this.matchTool(rule, server, tool)) continue;
      this.recordUsage(userId, server, tool);
      return { allowed: rule.effect === "allow", reason: rule.effect === "allow" ? "Rule matched" : "Explicit deny", ruleId: rule.id || "unknown" };
    }

    return { allowed: this.defaultEffect === "allow", reason: `Default ${this.defaultEffect}`, ruleId: "default" };
  }

  matchSubject(rule, userId, groups) {
    if (!rule.subjects) return true;
    const { users = [], groups: ruleGroups = [] } = rule.subjects;
    if (users.length > 0 && !users.includes(userId)) return false;
    if (ruleGroups.length > 0 && !ruleGroups.some(g => groups.includes(g))) return false;
    return true;
  }

  matchServer(rule, serverName) {
    if (!rule.servers) return true;
    return rule.servers.some(s => s.name === serverName || s.name === "*");
  }

  matchTool(rule, serverName, toolName) {
    const serverRule = rule.servers?.find(s => s.name === serverName || s.name === "*");
    if (!serverRule) return true;
    if (!serverRule.tools) return true;
    return serverRule.tools.some(t => {
      if (t === "*") return true;
      if (t.endsWith("_*") || t.endsWith(".*")) {
        return toolName.startsWith(t.slice(0, -2));
      }
      return t === toolName;
    });
  }

  checkBudget(userId) {
    const budget = this.budgets.get(userId);
    if (!budget) return true;
    const limit = budget.maxTools || 50;
    return budget.toolCount < limit;
  }

  checkRateLimit(key) {
    const limit = this.rateLimits.get(key);
    if (!limit) return true;
    const now = Date.now();
    if (now > limit.reset) { this.rateLimits.delete(key); return true; }
    return limit.count < (limit.max || 100);
  }

  recordUsage(userId, server, tool) {
    let budget = this.budgets.get(userId);
    if (!budget) { budget = { toolCount: 0, maxTools: 50 }; this.budgets.set(userId, budget); }
    budget.toolCount++;
    const rlKey = `${userId}:${server}`;
    let rl = this.rateLimits.get(rlKey);
    if (!rl || Date.now() > rl.reset) { rl = { count: 0, max: 100, reset: Date.now() + 60000 }; this.rateLimits.set(rlKey, rl); }
    rl.count++;
  }
}
