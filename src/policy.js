/**
 * Policy Engine — YAML policy-as-code with default-deny posture.
 * Tool-level RBAC, context budget management, rate limiting.
 */
export class PolicyEngine {
  constructor({ rules = [], defaultEffect = "deny", storage = null } = {}) {
    this.rules = rules;
    this.defaultEffect = defaultEffect;
    // storage: a { put, get, del } interface for persistence.
    // When null, uses in-memory Maps (backward compatible).
    this._storage = storage;
  }

  addRule(rule) { this.rules.push(rule); }

  // --- storage helpers ---

  _storedValue(table, key, defaultValue) {
    if (this._storage) {
      const v = this._storage.get(table, key);
      return v !== null ? v : (typeof defaultValue === "function" ? defaultValue() : defaultValue);
    }
    if (!this._mem) this._mem = { budgets: new Map(), rateLimits: new Map() };
    const map = table === "budgets" ? this._mem.budgets : this._mem.rateLimits;
    if (!map.has(key)) {
      if (defaultValue === null || defaultValue === undefined) return null;
      const val = typeof defaultValue === "function" ? defaultValue() : defaultValue;
      map.set(key, val);
    }
    return map.get(key);
  }

  _storeValue(table, key, value) {
    if (this._storage) { this._storage.put(table, key, value); return; }
    if (!this._mem) this._mem = { budgets: new Map(), rateLimits: new Map() };
    const map = table === "budgets" ? this._mem.budgets : this._mem.rateLimits;
    map.set(key, value);
  }

  // --- policy evaluation ---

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
    const budget = this._storedValue("budgets", userId, null);
    if (!budget) return true;
    const limit = budget.maxTools || 50;
    return budget.toolCount < limit;
  }

  checkRateLimit(key) {
    const limit = this._storedValue("rate_limits", key, null);
    if (!limit) return true;
    const now = Date.now();
    if (now > limit.reset) { this._delStored("rate_limits", key); return true; }
    return limit.count < (limit.max || 100);
  }

  recordUsage(userId, server, tool) {
    let budget = this._storedValue("budgets", userId, () => ({ toolCount: 0, maxTools: 50 }));
    budget.toolCount++;
    this._storeValue("budgets", userId, budget);

    const rlKey = `${userId}:${server}`;
    let rl = this._storedValue("rate_limits", rlKey, null);
    if (!rl || Date.now() > rl.reset) { rl = { count: 0, max: 100, reset: Date.now() + 60000 }; }
    rl.count++;
    this._storeValue("rate_limits", rlKey, rl);
  }

  _delStored(table, key) {
    if (this._storage) { this._storage.del(table, key); return; }
    if (!this._mem) return;
    const map = table === "budgets" ? this._mem.budgets : this._mem.rateLimits;
    map.delete(key);
  }
}
